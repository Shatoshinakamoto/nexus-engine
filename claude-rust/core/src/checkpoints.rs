//! File: claude-rust/core/src/checkpoints.rs
//!
//! Purpose: SHP-2, engine half (docs/roadmap/SHEPRD-CONCEPTS-PLAN.md): checkpoints of a whole checkout as hidden git
//! refs. A checkpoint holds the tracked files as they are on disk and the new files that git does not ignore, so that
//! what an agent turn changed can be seen and taken back. Used by `nexus checkpoint` (crate::trees_cli), agent turns
//! ([`TurnGuard`]), the Develop panel (crate::trees_bridge) and crate::rewind_fork.
//!
//! Layout: `refs/nexus/checkpoints/<16 hex of SHA-256 of the branch name>/<13-digit ms>-<8 hex>`, each a commit on the
//! commit that was checked out. The message is the record of our IDE's checkpoints (nexus-p2p-ide
//! docs/features/turn-checkpoints.md), and checkpoints under the IDE's own prefix are read as well.
//!
//! Inputs and trust boundaries: everything in the checkout, its `.git`, its refs and file names may come from a model or
//! a stranger: untrusted. The caller has the person's yes before [`Checkpoints::restore`].
//!
//! Security controls:
//! - Git runs through crate::git_run only (no hooks, filters, network, config of the repository checked first; CWE-94,
//!   CWE-829). Submodules are never opened.
//! - The person's index is copied to a private one in the data folder and never written while capturing (CWE-367).
//! - New files whose names look like secrets are left out before git reads them, and named ([`likely_secret`]; CWE-538,
//!   CWE-312). Git gets an explicit list of files, never "everything".
//! - A restore saves the present state first, never changes or removes a file that this saved state does not hold,
//!   follows no link (CWE-59) and accepts only plain paths below the checkout (CWE-22; NIST CP-9, CP-10).
//! - Files, bytes and kept checkpoints are capped (CWE-400); ids are a closed format (CWE-20); labels are cleaned and
//!   known secret shapes masked (CWE-117, CWE-312).
//!
//! Dependencies: crate::{git_run, path_locks, fsutil, rng}, nexus_redact, serde; no new crates.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::Serialize;

use crate::docs_kit::clean_max;
use crate::fsutil::{ensure_private_dir, exists, remove_file_force, write_file_atomic};
use crate::git_run::{is_oid, person_setting, run_capped, Git, Limits, Repo};
use crate::path_locks::{lock_path, ClaimReq, PathLocks, Who};
use crate::rng::random_hex;

type R<T> = Result<T, String>;

/// Where NEXUS writes, and where our IDE writes (read here too).
pub const PREFIX: &str = "refs/nexus/checkpoints/";
pub const IDE_PREFIX: &str = "refs/p2p-ide/checkpoints/";
/// First line of the record; the same for both programs.
const MAGIC: &str = "p2p-ide-checkpoint v1";
/// Checkpoints kept for one branch, and how many automatic ones are kept when it is full.
pub const KEEP: usize = 50;
const KEEP_AUTO: usize = 10;
/// New files of one checkpoint: count, bytes of one, bytes together.
pub const MAX_NEW_FILES: usize = 20_000;
pub const MAX_FILE: u64 = 50 << 20;
pub const MAX_TOTAL: u64 = 512 << 20;
/// Names kept in a record.
const MAX_NAMES: usize = 50;
/// Longest record line of names, and longest patch text.
const MAX_LINE: usize = 4 << 10;
pub const MAX_PATCH: usize = 2 << 20;
/// Labels of automatic checkpoints.
pub const TURN_START: &str = "agent turn start";
pub const TURN_END: &str = "agent turn end";
/// Longest single git call of an automatic checkpoint: a turn must not wait long for it.
const AUTO_LIMIT: Duration = Duration::from_secs(10);
/// Paths given to git in one argument list.
const CHUNK: usize = 200;
/// Branch name used when no branch is checked out.
const DETACHED: &str = "(detached)";

/// Names left out (or included on request): how many, and the first of them.
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct Names {
    pub count: usize,
    pub names: Vec<String>,
}

impl Names {
    pub(crate) fn of(all: &[String]) -> Names {
        Names {
            count: all.len(),
            names: all.iter().take(MAX_NAMES).cloned().collect(),
        }
    }

    /// `[number, [names]]` on one line. SECURITY: JSON, so a file name with a line break forges no field (CWE-117).
    fn line(&self) -> String {
        let mut n = self.names.len();
        loop {
            let s = serde_json::json!([self.count, &self.names[..n]]).to_string();
            if s.len() <= MAX_LINE || n == 0 {
                return s;
            }
            n -= 1;
        }
    }

    fn parse(s: &str) -> Names {
        let (count, names): (usize, Vec<String>) = serde_json::from_str(s).unwrap_or_default();
        Names {
            count: count.max(names.len()),
            names: names.into_iter().take(MAX_NAMES).collect(),
        }
    }
}

/// One checkpoint.
#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Checkpoint {
    pub id: String,
    pub commit: String,
    /// The commit that was checked out.
    pub head: String,
    pub branch: String,
    pub label: String,
    pub created_ms: f64,
    /// New files left out because their names look like secrets.
    pub skipped: Names,
    /// Such files that the person asked to include.
    pub included: Names,
    /// `nexus` or `ide`: who took it.
    pub by: &'static str,
}

/// What a restore did.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Restored {
    /// The checkpoint that holds the state from before.
    pub saved: String,
    pub written: usize,
    pub removed: usize,
    /// Files left as they are, because no checkpoint holds what they contain now or they look like secrets.
    pub left: Names,
    /// True when the branch went back to an older or other commit.
    pub moved: bool,
}

/// True for `<13 digits>-<8 hex>`.
pub fn is_checkpoint_id(s: &str) -> bool {
    let hex = |b: u8| b.is_ascii_digit() || (b'a'..=b'f').contains(&b);
    s.len() == 22
        && s.as_bytes()[13] == b'-'
        && s.bytes().take(13).all(|b| b.is_ascii_digit())
        && s.bytes().skip(14).all(hex)
}

/// True for a name that usually holds a secret (by name only, any case, in any folder).
///
/// Security: CWE-538. A superset of `agent_cli::is_secret_path`, the files an agent may never read.
pub fn likely_secret(path: &str) -> bool {
    const FOLDERS: [&str; 6] = [".ssh", ".gnupg", ".aws", ".docker", ".kube", "secrets"];
    const NAMES: [&str; 12] = [
        ".env",
        ".envrc",
        "credentials",
        ".credentials",
        ".netrc",
        "_netrc",
        ".npmrc",
        ".pypirc",
        ".git-credentials",
        ".pgpass",
        ".htpasswd",
        ".vault-token",
    ];
    const ENDS: [&str; 13] = [
        ".env",
        ".pem",
        ".key",
        ".p8",
        ".p12",
        ".pkcs12",
        ".pfx",
        ".ppk",
        ".jks",
        ".keystore",
        ".kdbx",
        ".kubeconfig",
        ".agekey",
    ];
    const DATA: [&str; 10] = [
        "json",
        "yml",
        "yaml",
        "toml",
        "ini",
        "xml",
        "csv",
        "txt",
        "properties",
        "conf",
    ];
    let p = path.to_lowercase();
    let (dirs, name) = p.rsplit_once('/').unwrap_or(("", &p));
    if dirs.split('/').any(|d| FOLDERS.contains(&d)) {
        return true;
    }
    if [".env.example", ".env.sample", ".env.template"].contains(&name) {
        return false;
    }
    let key_file = |k: &str| {
        name.strip_prefix(k)
            .is_some_and(|r| r.is_empty() || r.starts_with(['.', '_', '-']))
    };
    NAMES.contains(&name)
        || name.starts_with(".env.")
        || ENDS.iter().any(|e| name.ends_with(e))
        || ["id_rsa", "id_dsa", "id_ecdsa", "id_ed25519"]
            .into_iter()
            .any(key_file)
        || (name.starts_with("client_secret") && name.ends_with(".json"))
        || name.split_once('.').is_some_and(|(stem, ext)| {
            ["credentials", "secret", "secrets", "service-account"].contains(&stem)
                && DATA.contains(&ext)
        })
        || crate::agent_cli::is_secret_path(&p)
}

/// The part of the ref that stands for a branch. SECURITY: branch text never becomes part of a ref name (CWE-88).
pub fn branch_key(branch: &str) -> String {
    crate::audit::sha256_hex(branch)[..16].to_string()
}

fn clean_label(s: &str) -> String {
    clean_max(&nexus_redact::redact_counted(s).0, 200)
}

/// Splits git's NUL-separated names. A name that is not UTF-8 cannot be handled safely, so it is an error.
fn names_z(out: &[u8]) -> R<Vec<String>> {
    out.split(|b| *b == 0)
        .filter(|n| !n.is_empty())
        .map(|n| {
            String::from_utf8(n.to_vec()).map_err(|_| {
                "A file name here is not UTF-8, so NEXUS cannot save this folder.".into()
            })
        })
        .collect()
}

fn list_z<'a>(names: impl Iterator<Item = &'a String>) -> Vec<u8> {
    let mut v = Vec::new();
    for n in names {
        v.extend_from_slice(n.as_bytes());
        v.push(0);
    }
    v
}

/// A private index file, removed when it is dropped.
struct TempIndex(PathBuf);

impl Drop for TempIndex {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
        let mut lock = self.0.clone().into_os_string();
        lock.push(".lock");
        let _ = std::fs::remove_file(lock);
    }
}

/// One line of a tree comparison.
struct Change {
    old_mode: String,
    new_mode: String,
    /// A (only new), D (only old), M or T.
    kind: u8,
    path: String,
}

/// The state of the files as a git tree.
struct Taken {
    tree: String,
    skipped: Vec<String>,
    included: Vec<String>,
}

/// Checkpoints of one checkout.
#[derive(Clone, Debug)]
pub struct Checkpoints {
    repo: Repo,
    develop_dir: PathBuf,
    limit: Option<Duration>,
}

impl Checkpoints {
    /// The checkpoints of the checkout that holds `folder`. `develop_dir` is `<data>/develop`.
    pub fn open(develop_dir: &Path, folder: &Path) -> R<Checkpoints> {
        Ok(Checkpoints {
            repo: Repo::find(folder)?,
            develop_dir: develop_dir.to_path_buf(),
            limit: None,
        })
    }

    pub fn root(&self) -> &Path {
        &self.repo.root
    }

    fn git(&self) -> Git {
        let g = self
            .repo
            .git()
            .identity("NEXUS checkpoint", "checkpoint@nexus.invalid");
        match self.limit {
            Some(l) => g.limit(l),
            None => g,
        }
    }

    /// The branch that is checked out, or `(detached)`.
    pub fn branch(&self) -> R<String> {
        let (code, out) = self
            .git()
            .run(&["symbolic-ref", "--quiet", "--short", "HEAD"], None)?;
        let b = String::from_utf8_lossy(&out).trim().to_string();
        Ok(if code == 0 && !b.is_empty() {
            b
        } else {
            DETACHED.into()
        })
    }

    /// Err while a merge, rebase, cherry-pick, revert or another git program is at work.
    fn not_busy(&self) -> R<()> {
        const OPEN: [&str; 6] = [
            "MERGE_HEAD",
            "CHERRY_PICK_HEAD",
            "REVERT_HEAD",
            "rebase-merge",
            "rebase-apply",
            "sequencer",
        ];
        if OPEN.iter().any(|f| exists(&self.repo.git_dir.join(f))) {
            return Err("Finish or abort the merge, rebase, cherry-pick or revert first.".into());
        }
        if exists(&self.repo.git_dir.join("index.lock")) {
            return Err("Another git program is working here. Try again in a moment.".into());
        }
        Ok(())
    }

    fn temp_index(&self) -> R<TempIndex> {
        let dir = self.develop_dir.join("checkpoint-index");
        ensure_private_dir(&self.develop_dir)
            .and_then(|()| ensure_private_dir(&dir))
            .map_err(|_| "The checkpoint folder could not be made.".to_string())?;
        // SECURITY: an unpredictable name in an owner-only folder (CWE-377).
        Ok(TempIndex(dir.join(format!(
            "index-{}",
            random_hex(8).map_err(str::to_string)?
        ))))
    }

    /// The person's own list of ignored files, which crate::git_run switches off: here it keeps files out.
    fn person_excludes(&self) -> Option<String> {
        let mut cmd = std::process::Command::new("git");
        cmd.args([
            "config",
            "--global",
            "--type=path",
            "--get",
            "core.excludesFile",
        ])
        .current_dir(&self.repo.root);
        let named = run_capped(
            &mut cmd,
            &Limits {
                time: Duration::from_secs(10),
                output: 4096,
                log: false,
                group: false,
                input: None,
            },
        )
        .ok()
        .map(|r| String::from_utf8_lossy(&r.out).trim().to_string())
        .filter(|p| !p.is_empty());
        let usual = || {
            let env = |k: &str| {
                std::env::var_os(k)
                    .filter(|v| !v.is_empty())
                    .map(PathBuf::from)
            };
            env("XDG_CONFIG_HOME")
                .or_else(|| Some(env("HOME").or_else(|| env("USERPROFILE"))?.join(".config")))
                .map(|d| d.join("git").join("ignore").to_string_lossy().into_owned())
        };
        named.or_else(usual).filter(|p| {
            let p = Path::new(p);
            p.is_absolute() && p.is_file()
        })
    }

    /// New files that git does not ignore, in the private index's view; nested repositories are left out.
    fn new_files(&self, g: &Git) -> R<Vec<String>> {
        let mut g = g.clone();
        if let Some(p) = self.person_excludes() {
            g = g.setting(format!("core.excludesFile={p}"));
        }
        let mut v =
            names_z(&g.bytes(&["ls-files", "--others", "--exclude-standard", "-z"], None)?)?;
        v.retain(|n| !n.ends_with('/'));
        Ok(v)
    }

    /// A private index with the person's entries, and git that uses it.
    fn private_index(&self, head: &str) -> R<(TempIndex, Git)> {
        let t = self.temp_index()?;
        let g = self.git().index(&t.0);
        let own = self.repo.git_dir.join("index");
        // The copy keeps what the person staged, sparse entries, and the file times that make this fast.
        if std::fs::symlink_metadata(&own).is_ok_and(|m| m.is_file()) {
            let copied = std::fs::metadata(&own)
                .and_then(|m| m.modified())
                .and_then(|at| {
                    std::fs::copy(&own, &t.0)?;
                    // git compares each file's time with the time of the index itself: a file written at the same moment as
                    // the index is read again. A copy with a newer time would hide such a change and save the old text.
                    std::fs::File::options()
                        .write(true)
                        .open(&t.0)?
                        .set_modified(at)
                });
            copied.map_err(|_| "The git index could not be read.")?;
        } else {
            g.bytes(&["read-tree", head], None)?;
        }
        // With converted line endings git calls a file unchanged although its bytes differ from what it stores.
        // Then every file is read again, so that a restore brings back the bytes that were on disk.
        let converts = person_setting(&self.repo, "core.autocrlf", &["true", "input"]).is_some()
            || person_setting(&self.repo, "core.eol", &["crlf"]).is_some();
        if converts {
            let kept: Vec<String> = names_z(&g.bytes(&["ls-files", "-t", "-z"], None)?)?
                .into_iter()
                .filter_map(|l| l.strip_prefix("S ").map(str::to_string))
                .collect();
            let tree = g.text(&["write-tree"])?;
            g.bytes(&["read-tree", &tree], None)?;
            if !kept.is_empty() {
                g.bytes(
                    &["update-index", "--skip-worktree", "-z", "--stdin"],
                    Some(&list_z(kept.iter())),
                )?;
            }
        }
        Ok((t, g))
    }

    /// Writes the files as they are now into git's object store and returns their tree. `include`: names of likely
    /// secrets the person wants in.
    fn take_tree(&self, head: &str, include: &[String]) -> R<Taken> {
        let (_t, g) = self.private_index(head)?;
        // Tracked files that differ from the index, without looking into submodules.
        let mut changed = names_z(&g.bytes(
            &["diff-files", "--ignore-submodules=all", "--name-only", "-z"],
            None,
        )?)?;
        let (mut skipped, mut included) = (Vec::new(), Vec::new());
        let (mut count, mut total) = (0usize, 0u64);
        for n in self.new_files(&g)? {
            // SECURITY: decided by name, before git or NEXUS reads the file (CWE-538).
            if likely_secret(&n) {
                if !include.contains(&n) {
                    skipped.push(n);
                    continue;
                }
                included.push(n.clone());
            }
            let size = std::fs::symlink_metadata(self.repo.root.join(&n)).map_or(0, |m| m.len());
            count += 1;
            total += size;
            if count > MAX_NEW_FILES || size > MAX_FILE || total > MAX_TOTAL {
                return Err("Too many or too large new files for a checkpoint. Add build output and large files to .gitignore.".into());
            }
            changed.push(n);
        }
        if !changed.is_empty() {
            g.bytes(
                &[
                    "update-index",
                    "--add",
                    "--remove",
                    "--replace",
                    "-z",
                    "--stdin",
                ],
                Some(&list_z(changed.iter())),
            )
            .map_err(|_| "Some files here could not be read, so no checkpoint was made.")?;
        }
        Ok(Taken {
            tree: g.text(&["write-tree"])?,
            skipped,
            included,
        })
    }

    /// New files that would be left out because of their names (the question before a checkpoint by hand).
    pub fn likely_secrets(&self) -> R<Vec<String>> {
        let head = self.head()?;
        let (_t, g) = self.private_index(&head)?;
        let mut v = self.new_files(&g)?;
        v.retain(|n| likely_secret(n));
        Ok(v)
    }

    fn head(&self) -> R<String> {
        self.git().commit_of("HEAD")?.ok_or_else(|| {
            "This repository has no commit yet. Make a first commit, then take checkpoints.".into()
        })
    }

    /// Takes a checkpoint. `include`: names from [`Checkpoints::likely_secrets`] that the person wants in.
    pub fn create(&self, label: &str, include: &[String]) -> R<Checkpoint> {
        let c = self.make(label, include, false)?;
        self.prune(&c.branch, &[&c.id]);
        Ok(c)
    }

    /// Takes a checkpoint, or returns the newest one when it already holds exactly these files on this commit.
    pub fn create_or_same(&self, label: &str) -> R<Checkpoint> {
        let c = self.make(label, &[], true)?;
        self.prune(&c.branch, &[&c.id]);
        Ok(c)
    }

    fn make(&self, label: &str, include: &[String], or_same: bool) -> R<Checkpoint> {
        self.not_busy()?;
        let (head, branch) = (self.head()?, self.branch()?);
        let taken = self.take_tree(&head, include)?;
        let g = self.git();
        if or_same {
            if let Some(c) = self.list(Some(&branch))?.into_iter().next() {
                if c.head == head
                    && g.text(&["rev-parse", &format!("{}^{{tree}}", c.commit)])? == taken.tree
                {
                    return Ok(c);
                }
            }
        }
        let created_ms = crate::develop::now_ms();
        let id = format!(
            "{:013}-{}",
            created_ms as u64,
            random_hex(4).map_err(str::to_string)?
        );
        let c = Checkpoint {
            head,
            label: clean_label(label),
            created_ms,
            skipped: Names::of(&taken.skipped),
            included: Names::of(&taken.included),
            by: "nexus",
            commit: String::new(),
            id,
            branch,
        };
        // SECURITY: the record goes in on standard input, never as an argument (CWE-88).
        let record = format!(
            "{MAGIC}\n\nbranch: {}\nlabel: {}\ncreated_ms: {}\nskipped: {}\nincluded: {}\n",
            clean_max(&c.branch, 200),
            c.label,
            c.created_ms as u64,
            c.skipped.line(),
            c.included.line()
        );
        let out = g.bytes(
            &["commit-tree", &taken.tree, "-p", &c.head, "-F", "-"],
            Some(record.as_bytes()),
        )?;
        let commit = String::from_utf8_lossy(&out).trim().to_string();
        let name = format!("{PREFIX}{}/{}", branch_key(&c.branch), c.id);
        // An empty old value creates only; an existing ref is never overwritten.
        g.bytes(&["update-ref", &name, &commit, ""], None)?;
        Ok(Checkpoint { commit, ..c })
    }

    /// Keeps the newest [`KEEP`] of a branch; automatic ones beyond the newest [`KEEP_AUTO`] go first. Those in
    /// `safe` stay. A ref that cannot be removed is tried again next time.
    fn prune(&self, branch: &str, safe: &[&str]) {
        let Ok(mut all) = self.list(Some(branch)) else {
            return;
        };
        all.retain(|c| c.by == "nexus");
        let auto = |c: &Checkpoint| c.label == TURN_START || c.label == TURN_END;
        while all.len() > KEEP {
            let autos = all.iter().filter(|c| auto(c)).count();
            // `all` is newest first.
            let i = if autos > KEEP_AUTO {
                all.iter().rposition(auto)
            } else {
                None
            }
            .unwrap_or(all.len() - 1);
            let c = all.remove(i);
            if !safe.contains(&c.id.as_str()) {
                let name = format!("{PREFIX}{}/{}", branch_key(branch), c.id);
                let _ = self
                    .git()
                    .run(&["update-ref", "-d", &name, &c.commit], None);
            }
        }
    }

    /// Checkpoints, newest first: of one branch, or of all. Refs that are not such records are left out.
    pub fn list(&self, branch: Option<&str>) -> R<Vec<Checkpoint>> {
        let key = branch.map(|b| branch_key(b) + "/").unwrap_or_default();
        let mut out = Vec::new();
        for (prefix, by) in [(PREFIX, "nexus"), (IDE_PREFIX, "ide")] {
            let raw = self.git().bytes(
                &[
                    "for-each-ref",
                    "--format=%(refname)%00%(objectname)%00%(parent)%00%(contents)%00%01",
                    &format!("{prefix}{key}"),
                ],
                None,
            )?;
            for rec in String::from_utf8_lossy(&raw).split("\0\u{1}\n") {
                let f: Vec<&str> = rec.splitn(4, '\0').collect();
                let [name, commit, parent, body] = f[..] else {
                    continue;
                };
                let id = name.rsplit('/').next().unwrap_or("");
                // SECURITY: a planted ref must have the whole shape, else it does not exist for us (CWE-20, CWE-345).
                if !is_checkpoint_id(id)
                    || !is_oid(commit)
                    || !is_oid(parent)
                    || !body.starts_with(MAGIC)
                {
                    continue;
                }
                let field = |k: &str| {
                    body.lines()
                        .find_map(|l| l.strip_prefix(k)?.strip_prefix(": "))
                        .unwrap_or("")
                };
                let branch = clean_max(field("branch"), 200);
                if name != format!("{prefix}{}/{id}", branch_key(&branch)) {
                    continue;
                }
                out.push(Checkpoint {
                    id: id.into(),
                    commit: commit.into(),
                    head: parent.into(),
                    branch,
                    label: clean_max(field("label"), 200),
                    created_ms: id[..13].parse().unwrap_or(0.0),
                    skipped: Names::parse(field("skipped")),
                    included: Names::parse(field("included")),
                    by,
                });
            }
        }
        out.sort_by(|a, b| b.id.cmp(&a.id));
        Ok(out)
    }

    /// One checkpoint by id, on any branch.
    pub fn get(&self, id: &str) -> R<Checkpoint> {
        if !is_checkpoint_id(id) {
            return Err("That is not a checkpoint id (see: nexus checkpoint list).".into());
        }
        self.list(None)?
            .into_iter()
            .find(|c| c.id == id)
            .ok_or_else(|| "There is no such checkpoint any more.".into())
    }

    fn compare(&self, old: &str, new: &str) -> R<Vec<Change>> {
        let raw = self.git().bytes(
            &[
                "diff-tree",
                "-r",
                "-z",
                "--raw",
                "--no-renames",
                "--no-abbrev",
                old,
                new,
            ],
            None,
        )?;
        let mut out = Vec::new();
        let mut words = names_z(&raw)?.into_iter();
        while let (Some(meta), Some(path)) = (words.next(), words.next()) {
            let m: Vec<&str> = meta.trim_start_matches(':').split(' ').collect();
            let [old_mode, new_mode, _, _, kind] = m[..] else {
                return Err("git diff-tree gave an answer NEXUS does not know.".into());
            };
            out.push(Change {
                old_mode: old_mode.into(),
                new_mode: new_mode.into(),
                kind: kind.bytes().next().unwrap_or(b'?'),
                path,
            });
        }
        Ok(out)
    }

    /// The files that differ from the commit the checkpoint was taken on, with A (new), D (gone), M or T.
    pub fn changed(&self, c: &Checkpoint) -> R<Vec<(char, String)>> {
        Ok(self
            .compare(&c.head, &c.commit)?
            .into_iter()
            .map(|x| (char::from(x.kind), x.path))
            .collect())
    }

    /// The changes from checkpoint `from` to checkpoint `to`, or to the files as they are now, as (patch text, was it
    /// cut). The text is untrusted.
    ///
    /// Security: a file that only one side has and whose name looks like a secret is left out, so it neither shows
    /// up nor looks deleted (CWE-200). No external diff or text conversion runs (CWE-829).
    pub fn diff(&self, from: &str, to: Option<&str>) -> R<(String, bool)> {
        let a = self.get(from)?;
        let b = match to {
            Some(id) => self.get(id)?.commit,
            None => self.take_tree(&self.head()?, &a.included.names)?.tree,
        };
        let shown: Vec<String> = self
            .compare(&a.commit, &b)?
            .into_iter()
            .filter(|c| matches!(c.kind, b'M' | b'T') || !likely_secret(&c.path))
            .map(|c| c.path)
            .collect();
        let mut text = Vec::new();
        for part in shown.chunks(CHUNK) {
            let mut args = vec![
                "diff-tree",
                "-r",
                "-p",
                "--no-commit-id",
                "--no-ext-diff",
                "--no-textconv",
                "--no-color",
                "--no-renames",
                "--ignore-submodules=all",
                &a.commit,
                &b,
                "--",
            ];
            args.extend(part.iter().map(String::as_str));
            text.extend(self.git().bytes(&args, None)?);
            if text.len() > MAX_PATCH {
                break;
            }
        }
        let cut = text.len() > MAX_PATCH;
        text.truncate(MAX_PATCH);
        Ok((String::from_utf8_lossy(&text).into_owned(), cut))
    }

    /// Checks that `rel` may be changed by a restore: a plain path below the checkout with no link and no file on the
    /// way to it. SECURITY: names come from git objects (CWE-22, CWE-59).
    fn reachable(&self, rel: &str) -> bool {
        if lock_path(rel).as_deref() != Ok(rel) {
            return false;
        }
        let mut at = self.repo.root.clone();
        let parts: Vec<&str> = rel.split('/').collect();
        for p in &parts[..parts.len() - 1] {
            at.push(p);
            match std::fs::symlink_metadata(&at) {
                Ok(m) if m.is_dir() => {}
                Ok(_) => return false,
                Err(_) => return true, // nothing there: the folders will be made
            }
        }
        true
    }

    /// Puts the files back to checkpoint `id`. The caller has asked the person.
    ///
    /// Steps: refuse in a merge or rebase, on another branch, or while an agent holds a path here; take a checkpoint of
    /// the present state; move the branch and the index to the checkpoint's commit (no file changes); then remove and
    /// write only files that differ. Ignored files and likely secrets that the saved state does not hold stay.
    pub fn restore(&self, id: &str) -> R<Restored> {
        let c = self.get(id)?;
        self.not_busy()?;
        if self.branch()? != c.branch {
            return Err(format!(
                "That checkpoint was taken on another branch ({}). Switch to it first.",
                c.branch
            ));
        }
        // SHP-1: no agent writes meanwhile. An agent that holds a path here stops the restore.
        let locks = PathLocks::open(&self.develop_dir, &self.repo.root)?;
        let turn = format!("restore-{}", random_hex(4).map_err(str::to_string)?);
        let ask = ClaimReq {
            paths: vec![".".into()],
            turn: turn.clone(),
            note: "restoring a checkpoint".into(),
            ..Default::default()
        };
        if let crate::path_locks::Claim::Refused { why } = locks.claim(&Who::Person, &ask)?.0 {
            return Err(format!("An agent is working here: {why}."));
        }
        let done = self.restore_locked(&c);
        let _ = locks.release(&Who::Person, Some(&turn), &[]);
        done
    }

    fn restore_locked(&self, c: &Checkpoint) -> R<Restored> {
        let what = if c.label.is_empty() { &c.id } else { &c.label };
        // A likely secret goes into the saved state only when the person included it before: without a copy, writing
        // it over could not be undone.
        let saved = self.make(
            &format!("before restore of {what}"),
            &c.included.names,
            false,
        )?;
        self.prune(&c.branch, &[&saved.id, &c.id]);
        let g = self.git();
        let changes = self.compare(&saved.commit, &c.commit)?;
        let link = |m: &str| m == "160000";
        let mut left: BTreeSet<String> = BTreeSet::new();
        let (mut gone, mut write) = (Vec::new(), Vec::new());
        for x in changes {
            if link(&x.old_mode) || link(&x.new_mode) {
                left.insert(x.path); // a submodule: its folder has a repository of its own
            } else if x.kind == b'D' {
                gone.push(x.path);
            } else {
                write.push((x.path, x.kind));
            }
        }
        let undo = format!(
            "The state before is in checkpoint {}: nexus checkpoint restore {}",
            saved.id, saved.id
        );
        let failed = |what: &str| format!("{what} {undo}");
        if self.head()? != saved.head || self.branch()? != c.branch {
            return Err("The branch changed at this moment, so nothing was restored.".into());
        }
        g.bytes(&["reset", "--quiet", "--mixed", &c.head], None)
            .map_err(|_| "git could not move the branch, so nothing was restored.")?;
        let mut removed = 0;
        for p in &gone {
            // SECURITY: a likely secret is never removed, whatever the saved state holds.
            if likely_secret(p) || !self.reachable(p) {
                left.insert(p.clone());
                continue;
            }
            remove_file_force(&self.repo.root.join(p)).map_err(|_| {
                failed("A file could not be removed; it may be open in another program.")
            })?;
            removed += 1;
        }
        let mut ok = Vec::new();
        for (p, kind) in write {
            let at = self.repo.root.join(&p);
            if kind == b'A' && self.reachable(&p) {
                drop_empty_dirs(&at);
            }
            // SECURITY: what is there now is in no checkpoint (ignored, or left out as a secret): it stays (NIST CP-9).
            if !self.reachable(&p) || (kind == b'A' && std::fs::symlink_metadata(&at).is_ok()) {
                left.insert(p);
            } else {
                ok.push(p);
            }
        }
        if !ok.is_empty() {
            let t = self.temp_index()?;
            let g = g.index(&t.0);
            g.bytes(&["read-tree", &c.commit], None)
                .and_then(|_| {
                    g.bytes(
                        &["checkout-index", "--force", "-z", "--stdin"],
                        Some(&list_z(ok.iter())),
                    )
                })
                .map_err(|_| {
                    failed("Some files could not be written; one may be open in another program.")
                })?;
        }
        Ok(Restored {
            moved: saved.head != c.head,
            saved: saved.id,
            written: ok.len(),
            removed,
            left: Names::of(&left.into_iter().collect::<Vec<_>>()),
        })
    }

    // ---- automatic checkpoints around agent turns ----

    /// One switch for a repository: its linked worktrees share it.
    fn auto_file(&self) -> PathBuf {
        let name = self.repo.common.to_string_lossy();
        self.develop_dir
            .join("checkpoint-auto")
            .join(crate::audit::sha256_hex(&name))
    }

    /// True when the person switched automatic checkpoints on for this repository. Any doubt is off.
    pub fn auto(&self) -> bool {
        matches!(crate::fsutil::read_text_capped(&self.auto_file(), 16), Ok(Some(t)) if t.trim() == "on")
    }

    pub fn set_auto(&self, on: bool) -> R<()> {
        let f = self.auto_file();
        let failed = |_| "The switch could not be saved.".to_string();
        if !on {
            return remove_file_force(&f).map_err(failed);
        }
        ensure_private_dir(&self.develop_dir).map_err(failed)?;
        ensure_private_dir(f.parent().unwrap_or(&self.develop_dir)).map_err(failed)?;
        write_file_atomic(&f, b"on\n").map_err(failed)
    }
}

/// Removes a folder that holds nothing but empty folders; anything else stays (`remove_dir` refuses it).
fn drop_empty_dirs(at: &Path) {
    if !std::fs::symlink_metadata(at).is_ok_and(|m| m.is_dir()) {
        return;
    }
    for e in std::fs::read_dir(at)
        .into_iter()
        .flatten()
        .flatten()
        .take(1000)
    {
        drop_empty_dirs(&e.path());
    }
    let _ = std::fs::remove_dir(at);
}

/// The automatic checkpoints of one agent turn: one before (made by [`TurnGuard::start`]) and one after (when dropped),
/// only if files changed. They never fail a turn.
pub struct TurnGuard {
    cp: Option<Checkpoints>,
    start: Option<Checkpoint>,
}

impl TurnGuard {
    /// Does nothing unless the person switched automatic checkpoints on for the repository of `folder`. `say` gets one
    /// line when a checkpoint that was wanted could not be made.
    pub fn start(
        develop_dir: Option<&Path>,
        folder: &Path,
        say: &mut dyn FnMut(String),
    ) -> TurnGuard {
        let cp = develop_dir
            .and_then(|d| Checkpoints::open(d, folder).ok())
            .filter(Checkpoints::auto)
            .map(|c| Checkpoints {
                limit: Some(AUTO_LIMIT),
                ..c
            });
        let start = cp
            .as_ref()
            .and_then(|c| match c.create_or_same(TURN_START) {
                Ok(x) => Some(x),
                Err(e) => {
                    say(format!("no checkpoint before this turn: {e}"));
                    None
                }
            });
        TurnGuard { cp, start }
    }

    /// The checkpoint that holds the files as they were when the turn started.
    pub fn id(&self) -> Option<&str> {
        self.start.as_ref().map(|c| c.id.as_str())
    }
}

impl Drop for TurnGuard {
    fn drop(&mut self) {
        if let Some(c) = &self.cp {
            let _ = c.create_or_same(TURN_END);
        }
    }
}

#[cfg(test)]
#[path = "checkpoints_tests.rs"]
mod tests;
