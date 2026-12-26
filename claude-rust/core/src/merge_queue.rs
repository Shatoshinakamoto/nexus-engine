//! File: claude-rust/core/src/merge_queue.rs
//!
//! Purpose: SHP-24 (docs/roadmap/SHEPRD-CONCEPTS-PLAN.md): a local merge queue for many threads that work on one
//! repository. Threads *offer* exact commits. One run merges the waiting offers, in order, into a private *future
//! branch*, runs the check the person approved **once for the group**, and only when it fails halves the group to find
//! the offer that breaks it. That offer goes back to its thread with the end of the output; the rest goes on. The
//! person then *lands* the tested future on the local target branch. Nothing is ever pushed. Owner's rule served:
//! prove CI locally before any push.
//!
//! Where things live: `<data>/develop/queues/<key>/` with `queue.json` (offers and results), `queue.lock` (short
//! store lock), `run.lock` (held by the one runner; the kernel releases it when the runner stops), `repo/` (a private
//! git folder that reads the person's objects through `alternates` and keeps new merge commits to itself) and `work/`
//! (the files of the commit under test). `<key>` comes from the repository's shared git folder, so all its worktrees
//! use one queue. The person's checkout is not touched before Land.
//!
//! Inputs and trust boundaries: offers (commit names, titles) from models and terminals, and the offered commits
//! themselves, are untrusted. Outputs: queue records, coordinator messages, events (crate::event_log), and on Land
//! objects plus one moved branch in the person's repository.
//!
//! Security controls:
//! - Offered code runs only inside the approved check (`check_digest` must match, asked again before every run,
//!   CWE-862, CWE-367), with the reduced environment of crate::work_loop, a time limit, a bounded log, its whole
//!   process group stopped, and in the sandbox of crate::agent_cli without network by default (NIST SC-39, SC-7).
//! - The merge works on git objects only (`git merge-tree`), so no file of an offer is written before its test and no
//!   merge driver, filter, hook or submodule of an offer can run (CWE-94, CWE-829); see crate::git_run. Files are
//!   written to a fresh folder without a `.git` for every check, so one offer cannot prepare the next one's test.
//! - A model may offer, list and withdraw as its own thread, in repositories attached to its project; it can never
//!   run, land or approve (NIST AC-3, AC-6, CWE-639). Those functions are reached only from the person's faces.
//! - Land is a compare-and-swap: the target must still be the commit the test started from (CWE-367), and a checked
//!   out target must be clean.
//! - Bounded: offers, group size, check runs per run, tree size, stored output (CWE-400, CWE-770). Names from commits
//!   are cleaned before they are stored (CWE-150). Messages to threads hold ids and fixed words, never text from an
//!   offer, because they carry `system` trust (OWASP LLM01).
//!
//! Dependencies: crate::git_run, crate::develop, crate::coord, crate::event_log, crate::agent_cli (sandbox); git 2.38
//! or newer. No new crates.

use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::agent_cli::{jail, Sandbox};
use crate::audit::sha256_hex_bytes;
use crate::coord::CoordStore;
use crate::develop::{self, exclusive_lock, is_id, now_ms, DevelopStore};
use crate::docs_kit::valid_rev;
use crate::event_log::{Draft, EventLog};
use crate::fsutil::{ensure_private_dir, open_append_private, read_text_capped, write_file_atomic};
use crate::git_run::{
    is_branch, is_oid, person_setting, plain_path, run_capped, Git, Limits, Repo,
};
use crate::rng::random_hex;

type R<T> = Result<T, String>;

pub const QUEUE_VERSION: u32 = 1;
pub const MAX_QUEUE_BYTES: usize = 8 << 20;
/// Offers waiting, in test or ready at one time.
pub const MAX_OPEN: usize = 200;
/// Of those, most from one thread.
pub const MAX_OPEN_PER_THREAD: usize = 20;
/// Finished offers kept for the list.
pub const KEEP_CLOSED: usize = 200;
/// Most offers one run takes; the rest waits for the next run.
pub const MAX_GROUP: usize = 32;
/// Check runs one run may use: default and most.
pub const DEFAULT_CHECKS: usize = 16;
pub const MAX_CHECKS: usize = 64;
/// End of a failed check's output kept with the offer.
pub const MAX_TAIL: usize = 4 * 1024;
/// Largest tree written out for a check.
pub const MAX_TREE_FILES: usize = 300_000;
pub const MAX_TREE_BYTES: u64 = 8 << 30;
/// Conflicting file names kept per offer.
const MAX_FILES: usize = 50;
/// Most queues in one data folder.
const MAX_QUEUES: usize = 64;

/// States of an offer. `returned` offers carry a `reason`; a thread offers a new commit to try again.
pub const STATES: [&str; 6] = [
    "waiting",
    "testing",
    "ready",
    "landed",
    "returned",
    "withdrawn",
];

/// One offered commit.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", default)]
pub struct Offer {
    pub id: String,
    pub project_id: String,
    /// The thread that offers it; empty when the person did.
    pub thread_id: String,
    pub title: String,
    /// Full object id, resolved once when it was offered.
    pub commit: String,
    pub target: String,
    pub state: String,
    /// Why it has this state, in plain words.
    pub reason: String,
    /// Conflicting files (cleaned names).
    pub files: Vec<String>,
    /// End of the check's output when the offer broke it. Data from untrusted code.
    pub tail: String,
    pub at: f64,
    pub updated_at: f64,
}

impl Offer {
    fn open(&self) -> bool {
        matches!(self.state.as_str(), "waiting" | "testing" | "ready")
    }
}

/// A tested future branch: `tip` is `base` plus the offers, and it passed the check with this digest.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", default)]
pub struct Future {
    pub target: String,
    pub base: String,
    pub tip: String,
    pub offers: Vec<String>,
    pub check_digest: String,
    pub at: f64,
}

/// One repository's queue as stored.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", default)]
pub struct Queue {
    pub version: u32,
    pub key: String,
    pub project_id: String,
    /// The checkout the queue was made from; run and land work from here.
    pub root: String,
    /// The board check the person used last.
    pub check_id: String,
    pub offers: Vec<Offer>,
    pub futures: Vec<Future>,
    /// One plain sentence about the last run.
    pub last_run: String,
}

/// What a new offer says.
pub struct NewOffer<'a> {
    pub project: &'a str,
    /// The offering thread; None for the person.
    pub thread: Option<&'a str>,
    pub title: &'a str,
    pub rev: &'a str,
    pub target: Option<&'a str>,
}

/// Options of a run.
pub struct RunOptions<'a> {
    pub target: Option<&'a str>,
    pub check: Option<&'a str>,
    pub max_checks: usize,
    pub sandbox: Sandbox,
    pub allow_net: bool,
}

/// What a run did.
#[derive(Clone, Debug, Default, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct RunReport {
    pub target: String,
    pub base: String,
    pub tip: String,
    pub ready: Vec<String>,
    pub returned: Vec<String>,
    /// Offers that still wait (limit reached, target moved, or the target itself fails).
    pub waiting: Vec<String>,
    pub checks: usize,
    pub sandbox: String,
    pub note: String,
    /// End of the output when the target branch itself fails the check.
    pub tail: String,
}

/// What Land did.
#[derive(Clone, Debug, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Landed {
    pub target: String,
    pub from: String,
    pub to: String,
    pub offers: Vec<String>,
    /// The command for the person; NEXUS does not run it.
    pub push: String,
}

/// Removes control and bidi characters and cuts a name that came from a commit (CWE-150, CWE-1007).
fn clean(s: &str, max: usize) -> String {
    let bidi = |c: char| matches!(c, '\u{200e}' | '\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}');
    s.chars()
        .map(|c| {
            if c.is_control() || bidi(c) {
                '\u{fffd}'
            } else {
                c
            }
        })
        .take(max)
        .collect()
}

fn short(oid: &str) -> &str {
    &oid[..oid.len().min(10)]
}

/// The queue key of a repository: 16 hex characters from its shared git folder.
fn key_of(repo: &Repo) -> String {
    sha256_hex_bytes(repo.common.to_string_lossy().as_bytes())[..16].to_string()
}

fn is_key(s: &str) -> bool {
    s.len() == 16
        && s.bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

/// All queues of one Develop folder.
pub struct Queues {
    dir: PathBuf,
}

/// How a merge of one offer went.
enum Merged {
    Tip(String),
    Conflict(Vec<String>),
    Refused(String),
}

/// How a check went.
enum Checked {
    Pass,
    Fail(String),
    /// The limit of check runs is used up.
    Stop,
}

/// An offer that goes back: (offer, reason, conflicting files, output tail).
type Back = (Offer, String, Vec<String>, String);

/// Finds the breaking member of a chain whose whole fails: `test(n)` checks the first `n` members (0 < n < len).
/// Returns (members before it that passed together, its position counted from 1, the failing output), or None when
/// the check budget ran out. The member found is the one whose addition turns a passing chain into a failing one;
/// with 0 passing members the caller still has to know that the start itself passes.
fn halve(
    len: usize,
    tail: String,
    mut test: impl FnMut(usize) -> R<Checked>,
) -> R<Option<(usize, usize, String)>> {
    let (mut pass, mut fail, mut tail) = (0, len, tail);
    while fail - pass > 1 {
        let mid = pass + (fail - pass) / 2;
        match test(mid)? {
            Checked::Pass => pass = mid,
            Checked::Fail(t) => (fail, tail) = (mid, t),
            Checked::Stop => return Ok(None),
        }
    }
    Ok(Some((pass, fail, tail)))
}

impl Queues {
    /// The queues in `develop_dir` (the Develop folder).
    pub fn new(develop_dir: &Path) -> Self {
        Queues {
            dir: develop_dir.to_path_buf(),
        }
    }

    fn folder(&self, key: &str) -> PathBuf {
        self.dir.join("queues").join(key)
    }

    fn load(&self, key: &str) -> R<Option<Queue>> {
        if !is_key(key) {
            return Err("Unknown queue.".into());
        }
        let Some(t) = read_text_capped(&self.folder(key).join("queue.json"), MAX_QUEUE_BYTES)
            .map_err(|_| "The queue file could not be read.".to_string())?
        else {
            return Ok(None);
        };
        let q: Queue =
            serde_json::from_str(&t).map_err(|_| "The queue file is damaged.".to_string())?;
        // SECURITY: ids and names from the file reach git and paths, so they are checked again (CWE-20).
        let good = q.version == QUEUE_VERSION
            && q.key == key
            && is_id(&q.project_id)
            && (q.check_id.is_empty() || is_id(&q.check_id))
            && q.offers.len() <= MAX_OPEN + 2 * KEEP_CLOSED
            && q.offers.iter().all(|o| {
                is_id(&o.id)
                    && is_id(&o.project_id)
                    && (o.thread_id.is_empty() || is_id(&o.thread_id))
                    && is_oid(&o.commit)
                    && is_branch(&o.target)
                    && STATES.contains(&o.state.as_str())
            })
            && q.futures
                .iter()
                .all(|f| is_branch(&f.target) && is_oid(&f.base) && is_oid(&f.tip));
        good.then_some(Some(q))
            .ok_or_else(|| "The queue file is damaged.".into())
    }

    /// Changes a queue under its lock. `change` also returns the offers to tell about.
    fn update<T>(
        &self,
        key: &str,
        change: impl FnOnce(&mut Queue, f64) -> R<(T, Vec<Offer>)>,
    ) -> R<T> {
        let dir = self.folder(key);
        ensure_private_dir(&dir)
            .map_err(|_| "The queue folder could not be created.".to_string())?;
        let lock = exclusive_lock(
            &dir,
            "queue.lock",
            "The merge queue is busy. Try again in a moment.",
        )?;
        let mut q = self.load(key)?.unwrap_or(Queue {
            version: QUEUE_VERSION,
            key: key.to_string(),
            ..Default::default()
        });
        let (out, told) = change(&mut q, now_ms())?;
        // Old finished offers go first when there are many.
        let closed = q.offers.iter().filter(|o| !o.open()).count();
        let mut drop = closed.saturating_sub(KEEP_CLOSED);
        q.offers.retain(|o| {
            o.open() || drop == 0 || {
                drop -= 1;
                false
            }
        });
        let bytes = serde_json::to_vec_pretty(&q)
            .map_err(|_| "The queue could not be saved.".to_string())?;
        if bytes.len() > MAX_QUEUE_BYTES {
            return Err("The queue file is full.".into());
        }
        write_file_atomic(&dir.join("queue.json"), &bytes)
            .map_err(|_| "The queue could not be saved.".to_string())?;
        std::mem::drop(lock);
        self.tell(&told);
        Ok(out)
    }

    /// Tells about changed offers: one event each, and a coordinator message to the offering thread for the states it
    /// has to know about. Best effort: a thread without a role has no inbox, and the queue itself is already saved.
    fn tell(&self, offers: &[Offer]) {
        let drafts: Vec<Draft> = offers
            .iter()
            .map(|o| Draft {
                action: if o.state == "waiting" {
                    "offered".into()
                } else {
                    o.state.clone()
                },
                project: o.project_id.clone(),
                who: match o.state.as_str() {
                    "waiting" | "withdrawn" if !o.thread_id.is_empty() => o.thread_id.clone(),
                    "waiting" | "withdrawn" => "person".into(),
                    _ => "system".into(),
                },
                ids: vec![o.id.clone(), o.thread_id.clone()],
            })
            .collect();
        EventLog::new(&self.dir).append("queue", None, &drafts);
        let notes: Vec<(String, String)> = offers
            .iter()
            .filter(|o| !o.thread_id.is_empty())
            .filter_map(|o| {
                // SECURITY: fixed words, ids and a checked branch name only. Title, file names and output come from
                // the offer and would otherwise reach the thread with `system` trust (OWASP LLM01).
                let what = match o.state.as_str() {
                    "ready" => format!("passed the check together with the offers before it and is ready for {}. The person lands it.", o.target),
                    "landed" => format!("landed on the local branch {}.", o.target),
                    "returned" => format!("came back: {} See the details with the merge_queue tool (action list), fix it and offer the new commit.", o.reason),
                    _ => return None,
                };
                Some((o.thread_id.clone(), format!("Merge queue: your offer {} (commit {}) {what}", o.id, short(&o.commit))))
            })
            .collect();
        if !notes.is_empty() {
            let _ = CoordStore::new(self.dir.clone()).system_notes(&notes);
        }
    }

    /// Offers a commit. The commit name is resolved once, now; the queue keeps only the object id.
    ///
    /// Errors: unknown project or thread, a commit or target that does not exist, nothing new in the commit, a
    /// duplicate, too many open offers. Security: a model's `repo` must be a repository attached to its project
    /// ([`Queues::repo_for_model`]); the caller passes the bound thread, never one the model names.
    pub fn offer(&self, store: &DevelopStore, repo: &Repo, n: &NewOffer) -> R<Offer> {
        let b = store.load()?;
        develop::project_exists(&b, n.project)?;
        if let Some(t) = n.thread {
            let c = CoordStore::new(self.dir.clone()).load()?;
            let role = c
                .roles
                .iter()
                .find(|r| r.thread_id == t)
                .map(|r| r.project_id.as_str());
            let on_board = b
                .threads
                .iter()
                .find(|x| x.id == t)
                .map(|x| x.project_id.as_str());
            if role.or(on_board) != Some(n.project) {
                return Err("That thread does not belong to this project.".into());
            }
        }
        let title = develop::text(
            Some(&json!(n.title)),
            "title",
            develop::MAX_TITLE,
            false,
            true,
        )?;
        if !valid_rev(n.rev) {
            return Err("Name the commit by its id, a branch or HEAD.".into());
        }
        let git = repo.git();
        let target = match n.target {
            Some(t) if is_branch(t) => t.to_string(),
            Some(_) => return Err("That is not a branch name the queue accepts.".into()),
            None => {
                let mut found = None;
                for t in ["main", "master"] {
                    if git.commit_of(&format!("refs/heads/{t}"))?.is_some() {
                        found = Some(t.to_string());
                        break;
                    }
                }
                found.ok_or("Name the target branch.")?
            }
        };
        let base = git
            .commit_of(&format!("refs/heads/{target}"))?
            .ok_or("There is no such target branch here.")?;
        let commit = git
            .commit_of(n.rev)?
            .ok_or("There is no such commit here.")?;
        if git.is_ancestor(&commit, &base)? {
            return Err("The target branch already holds this commit.".into());
        }
        let key = key_of(repo);
        if self.load(&key)?.is_none() && self.keys().len() >= MAX_QUEUES {
            return Err("There are too many merge queues.".into());
        }
        let thread = n.thread.unwrap_or("").to_string();
        let id = format!("of_{}", random_hex(8).map_err(|e| e.to_string())?);
        self.update(&key, |q, now| {
            if q.project_id != n.project {
                // The queue belongs to the project of its open offers; an empty queue can change hands.
                if q.offers.iter().any(Offer::open) {
                    return Err("This repository's queue belongs to another project.".into());
                }
                q.project_id = n.project.to_string();
                q.check_id.clear();
            }
            let open = q.offers.iter().filter(|o| o.open());
            if open
                .clone()
                .any(|o| o.commit == commit && o.target == target)
            {
                return Err("This commit is already in the queue.".into());
            }
            if open.clone().count() >= MAX_OPEN
                || open.filter(|o| o.thread_id == thread).count() >= MAX_OPEN_PER_THREAD
            {
                return Err("Too many open offers. Withdraw one or wait for the next run.".into());
            }
            if !Path::new(&q.root).is_dir() || n.thread.is_none() {
                q.root = repo.root.to_string_lossy().into_owned();
            }
            let o = Offer {
                id,
                project_id: n.project.to_string(),
                thread_id: thread,
                title,
                commit,
                target,
                state: "waiting".into(),
                at: now,
                updated_at: now,
                ..Default::default()
            };
            q.offers.push(o.clone());
            Ok((o.clone(), vec![o]))
        })
    }

    /// The repository a model may use: `folder` (or the project's first attached repository) must belong to one of the
    /// folders the person attached to the project; a linked worktree of such a repository counts.
    /// Security: a model cannot point the queue at any other folder of this computer (NIST AC-3, CWE-22, CWE-639).
    pub fn repo_for_model(store: &DevelopStore, project: &str, folder: Option<&str>) -> R<Repo> {
        let b = store.load()?;
        let p = b
            .projects
            .iter()
            .find(|p| p.id == project)
            .ok_or("No such project.")?;
        let attached: Vec<Repo> = p
            .workspaces
            .iter()
            .filter_map(|w| Repo::open(Path::new(w)).ok())
            .collect();
        let none = "The project has no attached folder with a usable git repository.";
        match folder {
            None => attached.into_iter().next().ok_or_else(|| none.into()),
            Some(f) => {
                // One answer for "does not exist" and "not yours", so the reply does not tell which folders exist.
                let no = || {
                    "That folder is not a checkout of a repository attached to this project."
                        .to_string()
                };
                let r = Repo::open(Path::new(f)).map_err(|_| no())?;
                attached
                    .iter()
                    .any(|a| a.common == r.common)
                    .then_some(r)
                    .ok_or_else(no)
            }
        }
    }

    fn keys(&self) -> Vec<String> {
        let mut v: Vec<String> = fs::read_dir(self.dir.join("queues"))
            .into_iter()
            .flatten()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|k| is_key(k))
            .take(MAX_QUEUES)
            .collect();
        v.sort();
        v
    }

    /// Every queue, or those of one project.
    pub fn list(&self, project: Option<&str>) -> R<Vec<Queue>> {
        let mut out = Vec::new();
        for k in self.keys() {
            if let Some(mut q) = self.load(&k)? {
                if project.is_none_or(|p| p == q.project_id) {
                    // A runner that stopped in the middle left "testing" behind; without its lock nobody tests.
                    if q.offers.iter().any(|o| o.state == "testing")
                        && self.run_lock(&k, false).is_ok()
                    {
                        for o in q.offers.iter_mut().filter(|o| o.state == "testing") {
                            o.state = "waiting".into();
                        }
                    }
                    out.push(q);
                }
            }
        }
        Ok(out)
    }

    /// The queue of a repository.
    pub fn of_repo(&self, repo: &Repo) -> R<Queue> {
        self.load(&key_of(repo))?
            .ok_or_else(|| "This repository has no merge queue yet.".into())
    }

    /// Takes an offer back. `thread` limits it to that thread's own offers (a model); None is the person.
    pub fn withdraw(&self, id: &str, thread: Option<&str>) -> R<Offer> {
        // SECURITY: a foreign offer and an unknown one get the same answer (CWE-639, CWE-204).
        let mine = |o: &Offer| o.id == id && thread.is_none_or(|t| t == o.thread_id);
        for k in self.keys() {
            if self.load(&k)?.is_some_and(|q| q.offers.iter().any(mine)) {
                return self.update(&k, |q, now| {
                    let o = q
                        .offers
                        .iter_mut()
                        .find(|o| mine(o))
                        .ok_or("No such offer.")?;
                    if !o.open() {
                        return Err("This offer is already finished.".into());
                    }
                    o.state = "withdrawn".into();
                    o.reason = "Withdrawn.".into();
                    o.updated_at = now;
                    let o = o.clone();
                    drop_future(q, |f| f.offers.contains(&o.id), now);
                    Ok((o.clone(), vec![o]))
                });
            }
        }
        Err("No such offer.".into())
    }

    /// The runner's lock. Held for a whole run or landing; the kernel frees it when the process stops.
    /// `patient` tries for a second: a list that looks whether somebody runs, or a program that another thread is just
    /// starting (it holds copies of our open files until it begins), has the lock for a moment only.
    fn run_lock(&self, key: &str, patient: bool) -> R<File> {
        let dir = self.folder(key);
        ensure_private_dir(&dir)
            .map_err(|_| "The queue folder could not be created.".to_string())?;
        let f = open_append_private(&dir.join("run.lock"))
            .map_err(|_| "The queue lock could not be opened.".to_string())?;
        let until = Instant::now() + Duration::from_millis(if patient { 1_000 } else { 0 });
        while f.try_lock().is_err() {
            if Instant::now() >= until {
                return Err("Another run is working on this queue. Wait for it to end.".into());
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        Ok(f)
    }

    /// Tests the waiting offers of one target branch (module header). The caller is the person: this starts the
    /// approved check on offered code.
    pub fn run(
        &self,
        store: &DevelopStore,
        repo: &Repo,
        o: &RunOptions,
        log: &mut dyn Write,
    ) -> R<RunReport> {
        let key = key_of(repo);
        let before = self.of_repo(repo)?;
        let _run = self.run_lock(&key, true)?;
        let folder = self.folder(&key);
        // A crash in an earlier run left files and "testing" offers behind.
        remove_tree(&folder.join("work"))?;
        // Waiting offers first; then ready ones, which wait again when their target moved since the test.
        let of = |states: &[&str]| {
            before
                .offers
                .iter()
                .find(|x| states.contains(&x.state.as_str()))
        };
        let waiting_target = of(&["waiting", "testing"]).or_else(|| of(&["ready"]));
        let target = match (o.target, waiting_target) {
            (Some(t), _) if is_branch(t) => t.to_string(),
            (Some(_), _) => return Err("That is not a branch name the queue accepts.".into()),
            (None, Some(x)) => x.target.clone(),
            (None, None) => return Err("Nothing is waiting in this queue.".into()),
        };
        let check_id = o.check.unwrap_or(&before.check_id).to_string();
        if check_id.is_empty() {
            return Err("Say which approved check to run (--check ID).".into());
        }
        let check = approved_check(store, &before.project_id, &check_id)?;
        let digest = develop::check_digest(&check.argv, &check.workdir);
        let src = repo.git();
        let base = src
            .commit_of(&format!("refs/heads/{target}"))?
            .ok_or("The target branch is gone.")?;
        // Take the group and forget a future that no longer fits (target moved, other check).
        let (group, future) = self.update(&key, |q, now| {
            q.check_id = check_id.clone();
            q.root = repo.root.to_string_lossy().into_owned();
            for x in q.offers.iter_mut().filter(|x| x.state == "testing") {
                x.state = "waiting".into();
            }
            drop_future(
                q,
                |f| f.target == target && (f.base != base || f.check_digest != digest),
                now,
            );
            let mut group = Vec::new();
            for x in q
                .offers
                .iter_mut()
                .filter(|x| x.state == "waiting" && x.target == target)
                .take(MAX_GROUP)
            {
                x.state = "testing".into();
                x.reason.clear();
                x.updated_at = now;
                group.push(x.clone());
            }
            Ok((
                (
                    group,
                    q.futures.iter().find(|f| f.target == target).cloned(),
                ),
                vec![],
            ))
        })?;
        let result = (|| {
            if group.is_empty() {
                return Err("Nothing is waiting for this target branch.".to_string());
            }
            let mut job = Job {
                store,
                project: &before.project_id,
                check: &check,
                digest: &digest,
                opts: o,
                checks: 0,
                sandbox: "",
                work: folder.join("work"),
                private: private_repo(&folder.join("repo"), repo, future.is_some())?,
                src: &src,
                base: &base,
                log,
            };
            let sorted = job.sort(group, future.as_ref())?;
            let (checks, sandbox) = (job.checks, job.sandbox.to_string());
            Ok((sorted, checks, sandbox))
        })();
        let _ = remove_tree(&folder.join("work"));
        let (sorted, checks, sandbox) = match result {
            Ok(x) => x,
            Err(e) => {
                self.release(&key)?;
                return Err(e);
            }
        };
        // The target moved while the check ran: the test says nothing about the new target.
        let moved =
            src.commit_of(&format!("refs/heads/{target}"))?.as_deref() != Some(base.as_str());
        let mut report = RunReport {
            target: target.clone(),
            base: base.clone(),
            checks,
            sandbox,
            ..Default::default()
        };
        self.update(&key, |q, now| {
            let mut told = Vec::new();
            let in_test = |q: &Queue, id: &str| q.offers.iter().any(|x| x.id == id && matches!(x.state.as_str(), "testing" | "ready"));
            if !moved {
                for (b, reason, files, tail) in sorted.returned {
                    if let Some(x) = q.offers.iter_mut().find(|x| x.id == b.id && x.state == "testing") {
                        x.state = "returned".into();
                        (x.reason, x.files, x.tail, x.updated_at) = (reason, files, tail, now);
                        report.returned.push(x.id.clone());
                        told.push(x.clone());
                    }
                }
                // Someone withdrew an offer that is part of the tested future: that future must not land.
                let whole = sorted.accepted.iter().all(|id| in_test(q, id));
                if whole && !sorted.accepted.is_empty() {
                    q.futures.retain(|f| f.target != target);
                    q.futures.push(Future {
                        target: target.clone(),
                        base: base.clone(),
                        tip: sorted.tip.clone(),
                        offers: sorted.accepted.clone(),
                        check_digest: digest.clone(),
                        at: now,
                    });
                    report.tip = sorted.tip.clone();
                    report.ready = sorted.accepted.clone();
                    for x in q.offers.iter_mut().filter(|x| sorted.accepted.contains(&x.id) && x.state == "testing") {
                        x.state = "ready".into();
                        x.reason = "The check passed.".into();
                        x.updated_at = now;
                        told.push(x.clone());
                    }
                } else if !whole {
                    drop_future(q, |f| f.target == target, now);
                }
            } else {
                drop_future(q, |f| f.target == target, now);
            }
            for x in q.offers.iter_mut().filter(|x| x.state == "testing") {
                x.state = "waiting".into();
                x.updated_at = now;
            }
            report.waiting = q.offers.iter().filter(|x| x.state == "waiting" && x.target == target).map(|x| x.id.clone()).collect();
            report.tail = sorted.base_tail.clone();
            report.note = if moved {
                format!("{target} moved while the check ran, so nothing was decided. Run the queue again.")
            } else if !sorted.base_tail.is_empty() {
                format!("The check fails on {target} itself, so no offer was blamed. Fix {target} or the check first.")
            } else if sorted.stopped {
                format!("Stopped after {checks} check runs; the rest waits for the next run.")
            } else {
                format!("{} ready, {} returned, {} waiting after {checks} check run(s).", report.ready.len(), report.returned.len(), report.waiting.len())
            };
            q.last_run.clone_from(&report.note);
            Ok(((), told))
        })?;
        Ok(report)
    }

    /// Puts offers in test back to waiting after a run that could not finish.
    fn release(&self, key: &str) -> R<()> {
        self.update(key, |q, _| {
            for x in q.offers.iter_mut().filter(|x| x.state == "testing") {
                x.state = "waiting".into();
            }
            Ok(((), vec![]))
        })
    }

    /// Moves the local target branch to the tested future. The caller is the person. Never pushes.
    ///
    /// `shown` is the tested commit the person saw in a dialog: another one is refused (CWE-367).
    ///
    /// Errors: nothing ready, the target moved since the test, or the target is checked out with uncommitted changes
    /// (or in several places, or uses git filters that NEXUS does not run).
    pub fn land(&self, repo: &Repo, target: Option<&str>, shown: Option<&str>) -> R<Landed> {
        let key = key_of(repo);
        let q = self.of_repo(repo)?;
        let _run = self.run_lock(&key, true)?;
        let q = self.load(&key)?.unwrap_or(q);
        let f = match target {
            Some(t) => q.futures.iter().find(|f| f.target == t),
            None if q.futures.len() > 1 => {
                return Err("Several target branches are ready; name one.".into())
            }
            None => q.futures.first(),
        };
        let f = f
            .ok_or("Nothing is ready to land. Run the queue first.")?
            .clone();
        if shown.is_some_and(|t| t != f.tip) {
            return Err("The tested group changed while you were asked. Look again.".into());
        }
        if f.offers
            .iter()
            .any(|id| !q.offers.iter().any(|o| o.id == *id && o.state == "ready"))
        {
            return Err("The tested group changed. Run the queue again.".into());
        }
        let git = repo.git();
        let name = format!("refs/heads/{}", f.target);
        let moved = || {
            format!(
                "{} moved since the test, so nothing was landed. Run the queue again.",
                f.target
            )
        };
        if git.commit_of(&name)?.as_deref() != Some(f.base.as_str()) {
            return Err(moved());
        }
        if git.run(&["symbolic-ref", "-q", &name], None)?.0 == 0 {
            return Err(
                "The target branch is a link to another branch; name that one instead.".into(),
            );
        }
        let private = self.folder(&key).join("repo");
        // The checkout that has the target branch out, if any, is checked before anything is copied.
        let place = match checked_out_at(&git, &name)?.as_slice() {
            [] => None,
            [one] => Some(clean_checkout(one, repo, &f, &Git::at(&private))?),
            _ => return Err("The target branch is checked out in several places.".into()),
        };
        bring_objects(&private, &git, &f, &q)?;
        match place {
            Some(g) => {
                // Fast-forward only: git refuses when the branch is no longer an ancestor, or when a file that is not
                // in git would be overwritten.
                if g.run(
                    &["merge", "--ff-only", "--quiet", "--no-stat", &f.tip],
                    None,
                )?
                .0 != 0
                {
                    return Err("Git would not move the checked-out branch forward (it moved, or untracked files are in the way). Nothing was landed.".into());
                }
            }
            // SECURITY: compare and swap in git's own ref transaction (CWE-367).
            None => {
                if git
                    .run(
                        &[
                            "update-ref",
                            "--no-deref",
                            "-m",
                            "nexus merge queue",
                            &name,
                            &f.tip,
                            &f.base,
                        ],
                        None,
                    )?
                    .0
                    != 0
                {
                    return Err(moved());
                }
            }
        }
        if git.commit_of(&name)?.as_deref() != Some(f.tip.as_str()) {
            return Err("The branch did not move as expected; look at it before you go on.".into());
        }
        self.update(&key, |q, now| {
            let mut told = Vec::new();
            for o in q.offers.iter_mut().filter(|o| f.offers.contains(&o.id)) {
                o.state = "landed".into();
                o.reason = format!("Landed on {}.", f.target);
                o.updated_at = now;
                told.push(o.clone());
            }
            q.futures.retain(|x| x.target != f.target);
            q.last_run = format!("{} offer(s) landed on {}.", told.len(), f.target);
            Ok(((), told))
        })?;
        Ok(Landed {
            push: push_command(repo, &git, &f),
            target: f.target,
            from: f.base,
            to: f.tip,
            offers: f.offers,
        })
    }
}

/// Forgets futures that match and lets their ready offers wait again.
fn drop_future(q: &mut Queue, gone: impl Fn(&Future) -> bool, now: f64) {
    let ids: Vec<String> = q
        .futures
        .iter()
        .filter(|f| gone(f))
        .flat_map(|f| f.offers.clone())
        .collect();
    q.futures.retain(|f| !gone(f));
    for o in q
        .offers
        .iter_mut()
        .filter(|o| o.state == "ready" && ids.contains(&o.id))
    {
        o.state = "waiting".into();
        o.reason = "Waits for a new test.".into();
        o.updated_at = now;
    }
}

/// The board check, when it belongs to the project and its exact command is approved.
/// Security: CWE-862, CWE-367 (asked again before every check run).
fn approved_check(store: &DevelopStore, project: &str, id: &str) -> R<develop::Check> {
    let b = store.load()?;
    let c = b
        .checks
        .into_iter()
        .find(|c| c.id == id && c.project_id == project)
        .ok_or("No such check in this project.")?;
    if c.approved_digest.as_deref() != Some(develop::check_digest(&c.argv, &c.workdir).as_str()) {
        return Err("Approve this check in Develop before the queue runs it.".into());
    }
    Ok(c)
}

/// Deletes a folder tree (links are removed, not followed). Err when something keeps it (an open file on Windows).
fn remove_tree(dir: &Path) -> R<()> {
    match fs::remove_dir_all(dir) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
            Err("The queue's work folder could not be deleted; a program may still use it.".into())
        }
        _ => Ok(()),
    }
}

/// The private git folder: made fresh, unless `keep` and it is still there. It reads the person's objects through
/// `alternates` (nothing is copied, no transport runs) and new objects stay in it.
fn private_repo(dir: &Path, repo: &Repo, keep: bool) -> R<Git> {
    let git = Git::at(dir);
    if keep && dir.join("objects/info/alternates").is_file() {
        return Ok(git);
    }
    remove_tree(dir)?;
    if crate::git_run::version()? < (2, 38) {
        return Err("The merge queue needs git 2.38 or newer.".into());
    }
    let objects = plain_path(&repo.common.join("objects"))
        .to_string_lossy()
        .replace('\\', "/");
    if objects.contains(['\n', '\r']) || objects.starts_with(['"', '#']) {
        return Err("The repository's folder name cannot be used by git here.".into());
    }
    let format = repo.git().text(&["rev-parse", "--show-object-format"])?;
    let format = if format == "sha256" {
        "--object-format=sha256"
    } else {
        "--object-format=sha1"
    };
    let to = dir.to_string_lossy().into_owned();
    // An empty template: no sample hooks or config from this computer.
    Git::nowhere().bytes(
        &["init", "--bare", "--quiet", "--template=", format, &to],
        None,
    )?;
    let info = dir.join("objects/info");
    fs::create_dir_all(&info)
        .and_then(|()| fs::write(info.join("alternates"), format!("{objects}\n")))
        .map_err(|_| "The private repository could not be made.".to_string())?;
    Ok(git)
}

/// What sorting a group gave.
#[derive(Default)]
struct Sorted {
    /// Ids in the tested future, in order.
    accepted: Vec<String>,
    tip: String,
    returned: Vec<Back>,
    /// Output end when the target itself fails.
    base_tail: String,
    stopped: bool,
}

/// One run's tools and counters.
struct Job<'a> {
    store: &'a DevelopStore,
    project: &'a str,
    check: &'a develop::Check,
    digest: &'a str,
    opts: &'a RunOptions<'a>,
    checks: usize,
    sandbox: &'static str,
    work: PathBuf,
    private: Git,
    src: &'a Git,
    base: &'a str,
    log: &'a mut dyn Write,
}

impl Job<'_> {
    /// Sorts the group into the tested future, offers that go back, and offers that keep waiting.
    fn sort(&mut self, group: Vec<Offer>, future: Option<&Future>) -> R<Sorted> {
        let order: Vec<String> = group.iter().map(|o| o.id.clone()).collect();
        let mut out = Sorted {
            tip: future.map_or(self.base, |f| &f.tip).to_string(),
            accepted: future.map(|f| f.offers.clone()).unwrap_or_default(),
            ..Default::default()
        };
        // Does the start pass the check? A kept future did; the target branch is only asked when it matters.
        let mut start_passes = future.is_some();
        let mut rest = group;
        loop {
            // 1. Merge what is left, in order. An offer that conflicts is held: when the offer it conflicts with goes
            //    back itself, the held one gets another try.
            let mut tip = out.tip.clone();
            let mut chain: Vec<(Offer, String)> = Vec::new();
            let mut held: Vec<Back> = Vec::new();
            for o in rest {
                match self.merge(&tip, &o)? {
                    Merged::Tip(t) => {
                        tip = t;
                        chain.push((o, tip.clone()));
                    }
                    Merged::Conflict(files) => {
                        let why = format!(
                            "it conflicts with {} or an offer before it in {} file(s).",
                            o.target,
                            files.len()
                        );
                        held.push((o, why, files, String::new()));
                    }
                    Merged::Refused(why) => out.returned.push((o, why, vec![], String::new())),
                }
            }
            if chain.is_empty() {
                out.returned.extend(held);
                return Ok(out);
            }
            // 2. One check for the whole chain; halve it only when that fails.
            let _ = writeln!(self.log, "checking {} offer(s) together", chain.len());
            let tail = match self.test(&tip)? {
                Checked::Pass => {
                    out.tip = tip;
                    out.accepted.extend(chain.into_iter().map(|(o, _)| o.id));
                    out.returned.extend(held);
                    return Ok(out);
                }
                Checked::Stop => {
                    out.stopped = true;
                    return Ok(out);
                }
                Checked::Fail(t) => t,
            };
            let _ = writeln!(
                self.log,
                "the group fails; looking for the offer that breaks it"
            );
            let Some((pass, fail, tail)) =
                halve(chain.len(), tail, |n| self.test(&chain[n - 1].1))?
            else {
                out.stopped = true;
                return Ok(out);
            };
            if pass == 0 && !start_passes {
                // Blame an offer only when the branch without it passes.
                match self.test(&out.tip)? {
                    Checked::Pass => start_passes = true,
                    Checked::Fail(t) => {
                        out.base_tail = if t.is_empty() {
                            "(no output)".into()
                        } else {
                            t
                        };
                        return Ok(out);
                    }
                    Checked::Stop => {
                        out.stopped = true;
                        return Ok(out);
                    }
                }
            }
            if pass > 0 {
                out.tip.clone_from(&chain[pass - 1].1);
                start_passes = true;
            }
            let mut left = chain.split_off(fail);
            let (bad, _) = chain.pop().ok_or("The group is empty.")?;
            let _ = writeln!(self.log, "{} breaks the check", bad.id);
            out.accepted.extend(chain.into_iter().map(|(o, _)| o.id));
            out.returned.push((
                bad,
                "the check fails with it and passes without it.".into(),
                vec![],
                tail,
            ));
            rest = left
                .drain(..)
                .map(|(o, _)| o)
                .chain(held.into_iter().map(|h| h.0))
                .collect();
            rest.sort_by_key(|o| order.iter().position(|id| *id == o.id));
        }
    }

    /// Merges one offer onto `tip` without writing any file.
    fn merge(&self, tip: &str, o: &Offer) -> R<Merged> {
        let g = &self.private;
        if self.src.commit_of(&o.commit)?.as_deref() != Some(o.commit.as_str()) {
            return Ok(Merged::Refused(
                "its commit is no longer in the repository.".into(),
            ));
        }
        if g.is_ancestor(&o.commit, tip)? {
            return Ok(Merged::Tip(tip.to_string()));
        }
        let new = if g.is_ancestor(tip, &o.commit)? {
            o.commit.clone()
        } else {
            if g.run(&["merge-base", tip, &o.commit], None)?.0 != 0 {
                return Ok(Merged::Refused(format!(
                    "it shares no history with {}.",
                    o.target
                )));
            }
            // SECURITY: attributes (such as `merge=union`) come from the target branch, never from an offer, and no
            // merge driver is configured, so nothing of an offer runs here (CWE-94).
            let attr = format!("--attr-source={}", self.base);
            let base_args = [
                "merge-tree",
                "--write-tree",
                "-z",
                "--name-only",
                "--no-messages",
                tip,
                &o.commit,
            ];
            let args: Vec<&str> = if crate::git_run::version()? >= (2, 41) {
                std::iter::once(attr.as_str()).chain(base_args).collect()
            } else {
                base_args.to_vec()
            };
            let Ok((code, res)) = g.run(&args, None) else {
                return Ok(Merged::Refused(
                    "git could not merge it in the time and size it may use.".into(),
                ));
            };
            let mut parts = res
                .split(|b| *b == 0)
                .map(|p| String::from_utf8_lossy(p).trim().to_string());
            let tree = parts.next().unwrap_or_default();
            match code {
                0 if is_oid(&tree) => {}
                1 => {
                    let mut files: Vec<String> = parts
                        .take_while(|p| !p.is_empty())
                        .take(MAX_FILES)
                        .map(|p| clean(&p, 300))
                        .collect();
                    files.dedup();
                    return Ok(Merged::Conflict(files));
                }
                _ => return Ok(Merged::Refused("git could not merge it.".into())),
            }
            let message = format!(
                "Merge offer {} ({})\n\n{}\n",
                o.id,
                short(&o.commit),
                clean(&o.title, 200)
            );
            let made = g.bytes(
                &["commit-tree", &tree, "-p", tip, "-p", &o.commit, "-F", "-"],
                Some(message.as_bytes()),
            )?;
            let made = String::from_utf8_lossy(&made).trim().to_string();
            if !is_oid(&made) {
                return Err("git commit-tree failed.".into());
            }
            made
        };
        Ok(match self.tree_problem(&new) {
            Some(why) => Merged::Refused(why),
            None => Merged::Tip(new),
        })
    }

    /// Why a commit's files must not be written out: too many, too big, or names that reach into `.git`.
    /// Security: a small commit can describe an endless tree (CWE-409), so the listing is bounded in time and size.
    fn tree_problem(&self, commit: &str) -> Option<String> {
        let too_big = || Some("its files are too many or too big for a test folder.".to_string());
        let Ok(list) = self
            .private
            .bytes(&["ls-tree", "-r", "-l", "-z", "--full-tree", commit], None)
        else {
            return too_big();
        };
        let (mut n, mut size) = (0usize, 0u64);
        for rec in list.split(|b| *b == 0).filter(|r| !r.is_empty()) {
            let Some(tab) = rec.iter().position(|b| *b == b'\t') else {
                return too_big();
            };
            let (meta, path) = (&rec[..tab], &rec[tab + 1..]);
            n += 1;
            let bytes = String::from_utf8_lossy(meta)
                .split_whitespace()
                .nth(3)
                .and_then(|s| s.parse::<u64>().ok());
            size = size.saturating_add(bytes.unwrap_or(0));
            if path
                .split(|b| *b == b'/' || *b == b'\\')
                .any(|p| p == b".." || p.eq_ignore_ascii_case(b".git"))
            {
                return Some(
                    "it holds a file name that reaches into .git or a parent folder.".into(),
                );
            }
        }
        (n > MAX_TREE_FILES || size > MAX_TREE_BYTES)
            .then(too_big)
            .flatten()
    }

    /// Writes `commit` into a fresh folder and runs the approved check there.
    fn test(&mut self, commit: &str) -> R<Checked> {
        if self.checks >= self.opts.max_checks.clamp(1, MAX_CHECKS) {
            return Ok(Checked::Stop);
        }
        // SECURITY: the approval may have been taken back, or the command changed, while earlier checks ran.
        let now = approved_check(self.store, self.project, &self.check.id)?;
        if develop::check_digest(&now.argv, &now.workdir) != self.digest {
            return Err("The check changed during the run. Start again.".into());
        }
        self.checks += 1;
        remove_tree(&self.work)?;
        ensure_private_dir(&self.work)
            .map_err(|_| "The test folder could not be made.".to_string())?;
        let work = fs::canonicalize(&self.work)
            .map_err(|_| "The test folder could not be made.".to_string())?;
        let index = self.work.with_file_name("index");
        let _ = fs::remove_file(&index);
        let g = self
            .private
            .clone()
            .work_tree(&plain_path(&work))
            .index(&index);
        // Filters that the files name are not configured here, so git writes the stored content (an LFS file stays its
        // small pointer). A tree git refuses to write counts as a failed check, so halving finds its offer.
        if g.run(&["read-tree", commit], None)?.0 != 0
            || g.run(&["checkout-index", "-a", "-f", "-q"], None)?.0 != 0
        {
            let _ = writeln!(
                self.log,
                "check {}: the files could not be written",
                self.checks
            );
            return Ok(Checked::Fail(
                "(git could not write this commit's files)".into(),
            ));
        }
        // SECURITY: the work folder may be a link in an offered commit; it must stay inside (CWE-59, CWE-22).
        let dir = match fs::canonicalize(work.join(&self.check.workdir)) {
            Ok(d) if d.is_dir() && d.starts_with(&work) => plain_path(&d),
            _ => {
                return Ok(Checked::Fail(
                    "(the check's work folder is missing in this commit)".into(),
                ))
            }
        };
        let work = plain_path(&work);
        let (mut argv, _, label) = jail(
            &self.check.argv,
            &work,
            self.opts.sandbox,
            self.opts.allow_net,
        )?;
        // The sandbox starts in the folder it opens; the check may name one below it.
        if let Some(i) = argv
            .iter()
            .position(|a| a == "--chdir")
            .filter(|_| argv.len() > self.check.argv.len())
        {
            argv[i + 1] = dir.to_string_lossy().into_owned();
        }
        self.sandbox = label;
        let mut cmd = Command::new(&argv[0]);
        cmd.args(&argv[1..]).current_dir(&dir).env_clear();
        for k in crate::work_loop::CHECK_ENV {
            if let Some(v) = std::env::var_os(k) {
                cmd.env(k, v);
            }
        }
        cmd.env("CI", "true")
            .env("NEXUS_DEVELOP_CHECK", "1")
            .env("PYTHONDONTWRITEBYTECODE", "1");
        let start = Instant::now();
        let ran = run_capped(
            &mut cmd,
            &Limits {
                time: Duration::from_secs(
                    self.check.timeout_secs.clamp(1, develop::MAX_CHECK_SECS),
                ),
                output: MAX_TAIL,
                log: true,
                group: true,
                input: None,
            },
        )?;
        let passed = ran.status.is_some_and(|s| s.success());
        let _ = writeln!(
            self.log,
            "check {}: {} after {:.1} s ({label})",
            self.checks,
            if passed { "passed" } else { "failed" },
            start.elapsed().as_secs_f64()
        );
        if passed {
            return Ok(Checked::Pass);
        }
        let mut tail = develop::tail_text(&ran.out, MAX_TAIL);
        match ran.status {
            None => tail.push_str("\n(stopped: time limit reached)"),
            Some(s) => tail.push_str(&format!(
                "\n(exit code {})",
                s.code().map_or("none".into(), |c| c.to_string())
            )),
        }
        Ok(Checked::Fail(tail))
    }
}

/// Folders where the branch `name` is checked out.
fn checked_out_at(git: &Git, name: &str) -> R<Vec<PathBuf>> {
    let list = git.bytes(&["worktree", "list", "--porcelain", "-z"], None)?;
    let list = String::from_utf8_lossy(&list).into_owned();
    let (mut out, mut at) = (Vec::new(), "");
    for line in list.split('\0') {
        if let Some(p) = line.strip_prefix("worktree ") {
            at = p;
        } else if line.strip_prefix("branch ") == Some(name) {
            out.push(PathBuf::from(at));
        }
    }
    Ok(out)
}

/// Git for the checkout at `dir` when Land may update its files: the same repository, on the base commit, no
/// uncommitted change, no git filters in the new files.
fn clean_checkout(dir: &Path, repo: &Repo, f: &Future, private: &Git) -> R<Git> {
    let r = Repo::open(dir)?;
    if r.common != repo.common {
        return Err("The checkout of the target branch belongs to another repository.".into());
    }
    // The files on disk were written with the person's line-ending settings; compare and write with the same ones.
    let mut g = r.git();
    for s in [
        person_setting(&r, "core.autocrlf", &["true", "false", "input"]),
        person_setting(&r, "core.eol", &["lf", "crlf", "native"]),
    ]
    .into_iter()
    .flatten()
    {
        g = g.setting(s);
    }
    // SECURITY: filters (Git LFS and others) are programs from the person's config that NEXUS does not start. Updating
    // the files without them would write the wrong content, so Land refuses instead (CWE-94).
    let lost = |_| "The tested commits are gone. Run the queue again.".to_string();
    let listing = private
        .bytes(&["ls-tree", "-r", "-z", "--full-tree", &f.tip], None)
        .map_err(lost)?;
    for rec in listing.split(|b| *b == 0) {
        let rec = String::from_utf8_lossy(rec);
        if let Some((meta, path)) = rec
            .split_once('\t')
            .filter(|(_, p)| p.rsplit('/').next() == Some(".gitattributes"))
        {
            let oid = meta.split(' ').nth(2).filter(|o| is_oid(o)).unwrap_or("");
            let text = private
                .bytes(&["cat-file", "blob", oid], None)
                .unwrap_or_default();
            if String::from_utf8_lossy(&text).contains("filter=") {
                return Err(format!(
                    "{} uses git filters such as Git LFS ({}), and its branch is checked out. Check out another branch there first, land, and switch back.",
                    f.target,
                    clean(path, 100)
                ));
            }
        }
    }
    let status = g.bytes(
        &[
            "status",
            "--porcelain=v1",
            "-z",
            "--untracked-files=no",
            "--ignore-submodules=all",
        ],
        None,
    )?;
    if !status.is_empty() {
        return Err(format!("{} is checked out with uncommitted changes. Commit or stash them first; nothing was landed.", f.target));
    }
    Ok(g)
}

/// Copies the merge commits of a future into the person's repository (as a pack, over a pipe, no transport).
fn bring_objects(private: &Path, git: &Git, f: &Future, q: &Queue) -> R<()> {
    if git.commit_of(&f.tip)?.is_none() {
        let mut want = format!("{}\n^{}\n", f.tip, f.base);
        for o in q.offers.iter().filter(|o| f.offers.contains(&o.id)) {
            want.push_str(&format!("^{}\n", o.commit));
        }
        let lost = || "The tested commits are gone. Run the queue again.".to_string();
        let pack = Git::at(private)
            .bytes(
                &["pack-objects", "--stdout", "--revs", "--quiet"],
                Some(want.as_bytes()),
            )
            .map_err(|_| lost())?;
        git.bytes(&["index-pack", "--stdin"], Some(&pack))?;
    }
    // Everything the new tip needs must really be there before a branch points to it.
    git.bytes(
        &[
            "rev-list",
            "--objects",
            "--quiet",
            &f.tip,
            &format!("^{}", f.base),
        ],
        None,
    )
    .map(|_| ())
}

/// The exact push for the person: this commit to this branch, no force.
fn push_command(repo: &Repo, git: &Git, f: &Future) -> String {
    let remote = git
        .text(&[
            "config",
            "--local",
            "--get",
            &format!("branch.{}.remote", f.target),
        ])
        .unwrap_or_default();
    // SECURITY: shown for copying into a shell, so only a plain name is used (CWE-78).
    let plain = !remote.is_empty()
        && !remote.starts_with('-')
        && remote
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c));
    let remote = if plain { remote.as_str() } else { "origin" };
    let root = clean(&repo.root.to_string_lossy(), 4_096);
    let root = if cfg!(windows) {
        format!("\"{root}\"")
    } else {
        format!("'{}'", root.replace('\'', r"'\''"))
    };
    format!(
        "git -C {root} push {remote} {}:refs/heads/{}",
        f.tip, f.target
    )
}

/// The queues as JSON for a terminal, the window or a model. `thread` leaves only that thread's own offers and drops
/// the folder and the future (a model gets nothing about other threads' work, NIST AC-4).
pub fn view(queues: &[Queue], thread: Option<&str>) -> Value {
    json!({ "queues": queues.iter().map(|q| {
        let offers: Vec<&Offer> = q.offers.iter().rev().filter(|o| thread.is_none_or(|t| t == o.thread_id)).collect();
        match thread {
            Some(_) => json!({ "projectId": q.project_id, "offers": offers }),
            None => json!({
                "key": q.key, "projectId": q.project_id, "root": q.root, "checkId": q.check_id,
                "lastRun": q.last_run, "futures": q.futures, "offers": offers,
            }),
        }
    }).collect::<Vec<_>>() })
}

#[cfg(test)]
#[path = "merge_queue_tests.rs"]
mod tests;
