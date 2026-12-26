//! File: claude-rust/core/src/git_run.rs
//!
//! Purpose: one hardened way to run git for features that change repositories (first user: the local merge queue,
//! crate::merge_queue, plan row SHP-24). It finds a repository from a folder (also from a linked worktree), refuses
//! one whose config could make git start programs, and runs git with a fixed environment, pinned settings, a time
//! limit and an output limit. It also holds [`run_capped`], the bounded process runner the queue uses for checks.
//!
//! Inputs and trust boundaries: folders, their `.git` and every object in them may have been written by a model or
//! come from a stranger's commit: untrusted. The git program found on PATH is trusted.
//!
//! Security controls:
//! - Argument lists only, never a shell (CWE-78); callers pass object ids or names checked by
//!   [`is_branch`] / `docs_kit::valid_rev`, so nothing can become an option (CWE-88).
//! - Repository config is read here first and every key must be on the allow-list of crate::explain_diff (CWE-94);
//!   `.git` may be a folder or the gitfile of a linked worktree whose back link points to this very folder (CWE-59).
//! - No system or global config, attributes or templates; hooks, fsmonitor, pager, editor, prompts, signing, automatic
//!   gc and submodule recursion off; replace refs and lazy fetches off. The environment is cleared first (CWE-15,
//!   CWE-526), so an inherited `GIT_DIR` or `GIT_CONFIG_*` has no effect.
//! - No network unless the caller asks for it with [`Net::On`], and then only https and ssh (NIST SC-7, CM-7).
//! - Line endings and long paths pinned per call, so the person's settings cannot change what a commit holds.
//! - Time and output limits; a check's whole process group is stopped (CWE-400, CWE-770).
//! - Errors name the git subcommand only, no paths or git output (CWE-209).
//!
//! Dependencies: std, libc (process groups), crate::explain_diff (config allow-list), crate::win_sandbox (Windows
//! job). No new crates.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::explain_diff::{check_config_file, ConfigRefusal};
use crate::fsutil::read_text_capped;

type R<T> = Result<T, String>;

/// Longest run of one git command.
pub const GIT_LIMIT: Duration = Duration::from_secs(120);
/// Most output kept from one git command.
pub const GIT_OUTPUT: usize = 64 << 20;
/// How long readers may lag behind an ended process (something it left running may still hold its output open).
const DRAIN: Duration = Duration::from_secs(2);

/// Whether git may use the network.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Net {
    Off,
    /// https and ssh only.
    On,
}

/// What a bounded process gave.
#[derive(Debug)]
pub struct Ran {
    /// None when it was stopped at the time limit.
    pub status: Option<ExitStatus>,
    pub out: Vec<u8>,
    /// True when it printed more than was kept.
    pub cut: bool,
}

/// How [`run_capped`] treats a process.
pub struct Limits<'a> {
    pub time: Duration,
    /// Most output bytes kept.
    pub output: usize,
    /// true: standard output and error together, the last bytes kept (a check's log). false: standard output only,
    /// the first bytes kept (data for a parser).
    pub log: bool,
    /// Run it in its own process group (Unix) or job (Windows) and stop all of it at the end.
    pub group: bool,
    pub input: Option<&'a [u8]>,
}

/// Runs a prepared command with a time limit and an output limit.
///
/// Errors: the program could not be started. Security: bounded memory and time whatever the program does, also when
/// it leaves children behind that keep its output open (CWE-400).
pub fn run_capped(cmd: &mut Command, l: &Limits) -> R<Ran> {
    #[cfg(unix)]
    if l.group {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }
    let piped_or = |on: bool| if on { Stdio::piped() } else { Stdio::null() };
    let mut child = cmd
        .stdin(piped_or(l.input.is_some()))
        .stdout(Stdio::piped())
        .stderr(piped_or(l.log))
        .spawn()
        .map_err(|_| {
            "The program could not be started. Check that it is installed and on PATH.".to_string()
        })?;
    #[cfg(windows)]
    let _job = if l.group {
        // SECURITY: the job stops the whole process tree when it is dropped and caps processes and memory.
        match crate::win_sandbox::job::Job::for_pid(child.id()) {
            Some(j) => Some(j),
            None => {
                let _ = child.kill();
                let _ = child.wait();
                return Err("Windows could not put the command in a job; it was stopped.".into());
            }
        }
    } else {
        None
    };
    let kept: Arc<Mutex<(Vec<u8>, bool)>> = Arc::default();
    let mut readers = Vec::new();
    let mut read = |stream: Option<Box<dyn Read + Send>>| {
        let Some(mut s) = stream else { return };
        let (kept, cap, tail) = (kept.clone(), l.output, l.log);
        readers.push(std::thread::spawn(move || {
            let mut buf = [0u8; 16 * 1024];
            while let Ok(n) = s.read(&mut buf) {
                if n == 0 {
                    break;
                }
                let mut k = kept.lock().unwrap_or_else(|e| e.into_inner());
                if tail {
                    k.0.extend_from_slice(&buf[..n]);
                    if k.0.len() > 2 * cap {
                        let cut = k.0.len() - cap;
                        k.0.drain(..cut);
                        k.1 = true;
                    }
                } else {
                    let room = cap.saturating_sub(k.0.len()).min(n);
                    k.0.extend_from_slice(&buf[..room]);
                    // Read on without keeping it, so the program does not hang on a full pipe before the time limit.
                    k.1 |= room < n;
                }
            }
        }));
    };
    read(
        child
            .stdout
            .take()
            .map(|s| Box::new(s) as Box<dyn Read + Send>),
    );
    read(
        child
            .stderr
            .take()
            .map(|s| Box::new(s) as Box<dyn Read + Send>),
    );
    if let (Some(mut pipe), Some(data)) = (child.stdin.take(), l.input) {
        let data = data.to_vec();
        // On its own thread: a program that does not read its input must not block the time limit.
        std::thread::spawn(move || {
            let _ = pipe.write_all(&data);
        });
    }
    let start = Instant::now();
    let mut pause = Duration::from_millis(1);
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break Some(st),
            Ok(None) if start.elapsed() < l.time => {}
            _ => {
                stop_group(&child, l.group);
                let _ = child.kill();
                let _ = child.wait();
                break None;
            }
        }
        std::thread::sleep(pause);
        pause = (pause * 2).min(Duration::from_millis(50));
    };
    // Whatever the program left running goes too, so it cannot touch the next check's files.
    stop_group(&child, l.group);
    let end = Instant::now();
    while end.elapsed() < DRAIN && readers.iter().any(|r| !r.is_finished()) {
        std::thread::sleep(Duration::from_millis(2));
    }
    let mut k = kept.lock().unwrap_or_else(|e| e.into_inner());
    let (mut out, mut cut) = (std::mem::take(&mut k.0), k.1);
    if l.log && out.len() > l.output {
        out.drain(..out.len() - l.output);
        cut = true;
    }
    Ok(Ran { status, out, cut })
}

/// Stops the process group that `child` leads (Unix). On Windows the job does it.
fn stop_group(child: &std::process::Child, group: bool) {
    #[cfg(unix)]
    if group {
        if let Ok(pid) = i32::try_from(child.id()) {
            // SAFETY: kill(2) takes plain numbers. The group was made for this child, so it holds only what the child
            // started; when nothing is left in it the call fails and changes nothing.
            unsafe { libc::kill(-pid, libc::SIGKILL) };
        }
    }
    #[cfg(not(unix))]
    let _ = (child, group);
}

/// Removes the `\\?\` prefix that `canonicalize` adds on Windows; git and people get the plain form.
pub fn plain_path(p: &Path) -> PathBuf {
    let t = p.to_string_lossy();
    if let Some(rest) = t.strip_prefix(r"\\?\UNC\") {
        return PathBuf::from(format!(r"\\{rest}"));
    }
    match t.strip_prefix(r"\\?\") {
        Some(rest) => PathBuf::from(rest),
        None => p.to_path_buf(),
    }
}

fn real(p: &Path) -> R<PathBuf> {
    std::fs::canonicalize(p)
        .map(|p| plain_path(&p))
        .map_err(|_| "That folder does not exist.".to_string())
}

/// True for a full object id (SHA-1 or SHA-256 repository).
pub fn is_oid(s: &str) -> bool {
    matches!(s.len(), 40 | 64)
        && s.bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

/// True for a branch name this app passes to git: letters, digits and `._/-`, no empty, hidden or `.lock` part.
/// Security: stricter than git's own rule, so a name can never be an option, a range or another ref (CWE-88, CWE-22).
pub fn is_branch(s: &str) -> bool {
    (1..=200).contains(&s.len())
        && !s.starts_with('-')
        && !s.contains("..")
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"._/-".contains(&c))
        && s.split('/').all(|p| {
            !p.is_empty() && !p.starts_with('.') && !p.ends_with('.') && !p.ends_with(".lock")
        })
}

/// Git in one git folder, optionally with a folder of files and an index of its own.
#[derive(Clone, Debug)]
pub struct Git {
    git_dir: Option<PathBuf>,
    work_tree: Option<PathBuf>,
    index: Option<PathBuf>,
    net: Net,
    /// Extra `key=value` settings, fixed by callers (never from untrusted input).
    settings: Vec<String>,
    /// Name and mail address of the commits this git makes.
    who: (&'static str, &'static str),
    limit: Duration,
}

impl Git {
    /// Git without a repository (`git init DIR`, `git --version`).
    pub fn nowhere() -> Self {
        Git {
            git_dir: None,
            work_tree: None,
            index: None,
            net: Net::Off,
            settings: Vec::new(),
            // A neutral identity: commits the app makes are not signed off as the person.
            who: ("NEXUS merge queue", "merge-queue@nexus.invalid"),
            limit: GIT_LIMIT,
        }
    }

    /// Git in a git folder this app made itself.
    pub fn at(git_dir: &Path) -> Self {
        Git {
            git_dir: Some(git_dir.to_path_buf()),
            ..Git::nowhere()
        }
    }

    pub fn work_tree(mut self, dir: &Path) -> Self {
        self.work_tree = Some(dir.to_path_buf());
        self
    }

    pub fn index(mut self, file: &Path) -> Self {
        self.index = Some(file.to_path_buf());
        self
    }

    /// Lets this git use the network (https and ssh only).
    pub fn net(mut self, net: Net) -> Self {
        self.net = net;
        self
    }

    /// Adds a fixed `key=value` setting; it wins over the pinned ones.
    pub fn setting(mut self, kv: String) -> Self {
        self.settings.push(kv);
        self
    }

    /// Fixed author and committer of the commits this git makes.
    pub fn identity(mut self, name: &'static str, mail: &'static str) -> Self {
        self.who = (name, mail);
        self
    }

    /// Longest run of one command (default [`GIT_LIMIT`]).
    pub fn limit(mut self, d: Duration) -> Self {
        self.limit = d;
        self
    }

    /// The prepared command (module header: every switch and why).
    fn command(&self, args: &[&str]) -> Command {
        let mut cmd = Command::new("git");
        for kv in [
            "core.fsmonitor=false",
            "core.hooksPath=/dev/null",
            "core.pager=cat",
            "core.editor=false",
            "core.attributesFile=/dev/null",
            "core.excludesFile=/dev/null",
            "core.untrackedCache=false",
            "core.autocrlf=false",
            "core.safecrlf=false",
            "core.longpaths=true",
            "core.protectHFS=true",
            "core.protectNTFS=true",
            "credential.helper=",
            "commit.gpgSign=false",
            "log.showSignature=false",
            "submodule.recurse=false",
            "gc.auto=0",
            "maintenance.auto=false",
            "merge.autoStash=false",
            // SECURITY: no transport at all by default, also none to a local path (NIST SC-7).
            "protocol.allow=never",
        ] {
            cmd.args(["-c", kv]);
        }
        if self.net == Net::On {
            cmd.args([
                "-c",
                "protocol.https.allow=always",
                "-c",
                "protocol.ssh.allow=always",
            ]);
        }
        for kv in &self.settings {
            cmd.args(["-c", kv]);
        }
        cmd.arg("--no-pager").args(args).env_clear();
        for k in [
            "PATH",
            "SYSTEMROOT",
            "SystemRoot",
            "WINDIR",
            "TEMP",
            "TMP",
            "TMPDIR",
            "PATHEXT",
        ] {
            if let Some(v) = std::env::var_os(k) {
                cmd.env(k, v);
            }
        }
        if self.net == Net::On {
            for k in [
                "HOME",
                "USERPROFILE",
                "SSH_AUTH_SOCK",
                "HTTPS_PROXY",
                "https_proxy",
                "NO_PROXY",
                "SSL_CERT_FILE",
            ] {
                if let Some(v) = std::env::var_os(k) {
                    cmd.env(k, v);
                }
            }
        }
        for (k, v) in [
            ("GIT_CONFIG_NOSYSTEM", "1"),
            ("GIT_CONFIG_SYSTEM", "/dev/null"),
            ("GIT_CONFIG_GLOBAL", "/dev/null"),
            ("GIT_ATTR_NOSYSTEM", "1"),
            ("GIT_TERMINAL_PROMPT", "0"),
            ("GIT_OPTIONAL_LOCKS", "0"),
            ("GIT_NO_LAZY_FETCH", "1"),
            ("GIT_NO_REPLACE_OBJECTS", "1"),
            ("GIT_LITERAL_PATHSPECS", "1"),
            ("LC_ALL", "C"),
            ("GIT_AUTHOR_NAME", self.who.0),
            ("GIT_AUTHOR_EMAIL", self.who.1),
            ("GIT_COMMITTER_NAME", self.who.0),
            ("GIT_COMMITTER_EMAIL", self.who.1),
        ] {
            cmd.env(k, v);
        }
        if let Some(d) = &self.git_dir {
            cmd.env("GIT_DIR", d)
                .current_dir(self.work_tree.as_ref().unwrap_or(d));
        }
        if let Some(w) = &self.work_tree {
            cmd.env("GIT_WORK_TREE", w);
        }
        if let Some(i) = &self.index {
            cmd.env("GIT_INDEX_FILE", i);
        }
        cmd
    }

    /// Runs git; returns its exit code and standard output. Err when it did not start, ran too long or printed more
    /// than [`GIT_OUTPUT`].
    pub fn run(&self, args: &[&str], input: Option<&[u8]>) -> R<(i32, Vec<u8>)> {
        let r = run_capped(
            &mut self.command(args),
            &Limits {
                time: self.limit,
                output: GIT_OUTPUT,
                log: false,
                group: false,
                input,
            },
        )?;
        let name = args.iter().find(|a| !a.starts_with('-')).unwrap_or(&"");
        match r.status {
            None => Err(format!("git {name} took too long and was stopped.")),
            Some(_) if r.cut => Err(format!("git {name} printed more than NEXUS reads.")),
            Some(s) => Ok((s.code().unwrap_or(-1), r.out)),
        }
    }

    /// [`Git::run`] that must succeed; returns standard output.
    pub fn bytes(&self, args: &[&str], input: Option<&[u8]>) -> R<Vec<u8>> {
        match self.run(args, input)? {
            (0, out) => Ok(out),
            _ => Err(format!(
                "git {} failed.",
                args.iter().find(|a| !a.starts_with('-')).unwrap_or(&"")
            )),
        }
    }

    /// [`Git::bytes`] as trimmed text.
    pub fn text(&self, args: &[&str]) -> R<String> {
        Ok(String::from_utf8_lossy(&self.bytes(args, None)?)
            .trim()
            .to_string())
    }

    /// The commit a name stands for now, as a full object id; None when there is no such commit.
    /// Security: the caller checks the name (`valid_rev`, [`is_branch`]); `--end-of-options` is the second guard.
    pub fn commit_of(&self, rev: &str) -> R<Option<String>> {
        let want = format!("{rev}^{{commit}}");
        let (code, out) = self.run(
            &[
                "rev-parse",
                "--verify",
                "--quiet",
                "--end-of-options",
                &want,
            ],
            None,
        )?;
        let oid = String::from_utf8_lossy(&out).trim().to_string();
        Ok((code == 0 && is_oid(&oid)).then_some(oid))
    }

    /// True when `old` is `new` or one of its ancestors.
    pub fn is_ancestor(&self, old: &str, new: &str) -> R<bool> {
        match self
            .run(&["merge-base", "--is-ancestor", old, new], None)?
            .0
        {
            0 => Ok(true),
            1 => Ok(false),
            _ => Err("git merge-base failed.".into()),
        }
    }
}

/// The installed git's version as (major, minor).
pub fn version() -> R<(u32, u32)> {
    let t = Git::nowhere().text(&["version"])?;
    let mut n = t
        .split(' ')
        .nth(2)
        .unwrap_or("")
        .split('.')
        .map(|x| x.parse::<u32>().ok());
    match (n.next().flatten(), n.next().flatten()) {
        (Some(a), Some(b)) => Ok((a, b)),
        _ => Err("The git version could not be read.".into()),
    }
}

/// A person's repository, checked.
#[derive(Clone, Debug)]
pub struct Repo {
    /// Top folder of the checkout that was named.
    pub root: PathBuf,
    /// This checkout's git folder (`.git`, or `.git/worktrees/NAME` of the main one).
    pub git_dir: PathBuf,
    /// The git folder all worktrees share; it names the repository.
    pub common: PathBuf,
}

impl Repo {
    /// Finds and checks the repository that holds `dir` (an absolute path to an existing folder).
    ///
    /// Errors (fixed texts): not a repository, a submodule, a shallow clone, or a config that git should not be
    /// started with. Security: see the module header.
    pub fn open(dir: &Path) -> R<Repo> {
        let r = Repo::find(dir)?;
        if r.common.join("shallow").exists() {
            return Err("This is a shallow clone, so merges cannot be worked out. Run `git fetch --unshallow` first.".into());
        }
        Ok(r)
    }

    /// [`Repo::open`] without the refusal of shallow clones, for features that do not merge (checkpoints, worktrees).
    pub fn find(dir: &Path) -> R<Repo> {
        if !dir.is_absolute() {
            return Err("Give the repository's folder as an absolute path.".into());
        }
        let start = real(dir)?;
        let root = start
            .ancestors()
            .take(64)
            .find(|d| std::fs::symlink_metadata(d.join(".git")).is_ok())
            .ok_or("This folder is not a git repository.")?
            .to_path_buf();
        let dot = root.join(".git");
        let m =
            std::fs::symlink_metadata(&dot).map_err(|_| "This folder is not a git repository.")?;
        let odd =
            || "This checkout's .git does not belong to it; use the main checkout.".to_string();
        let (git_dir, common) = if m.is_dir() {
            (dot.clone(), dot)
        } else if m.is_file() {
            // A linked worktree: `.git` holds `gitdir: <main>/.git/worktrees/<name>`.
            let line = |p: &Path| {
                read_text_capped(p, 8_192)
                    .ok()
                    .flatten()
                    .map(|t| t.trim().to_string())
            };
            let to = line(&dot).ok_or_else(odd)?;
            let git_dir = real(&root.join(to.strip_prefix("gitdir:").ok_or_else(odd)?.trim()))
                .map_err(|_| odd())?;
            // Submodules have no `commondir`; they are their own repository and not handled here.
            let up = line(&git_dir.join("commondir"))
                .ok_or("This folder is a submodule; NEXUS works with its main repository only.")?;
            let common = real(&git_dir.join(up)).map_err(|_| odd())?;
            // SECURITY: the git folder must point back to this checkout, so a planted gitfile cannot borrow another
            // repository (CWE-59, CWE-441).
            let back = line(&git_dir.join("gitdir")).ok_or_else(odd)?;
            if real(&git_dir.join(back)).map_err(|_| odd())? != dot
                || git_dir.parent() != Some(&common.join("worktrees"))
            {
                return Err(odd());
            }
            (git_dir, common)
        } else {
            return Err("This checkout's .git is a link; use the main checkout.".into());
        };
        check_config_file(&common.join("config")).map_err(|e| match e {
            ConfigRefusal::Unreadable(why) => format!("NEXUS does not run git here: {why}."),
            ConfigRefusal::Include => "NEXUS does not run git here: .git/config includes other config files.".into(),
            ConfigRefusal::Key(k) => format!(
                "NEXUS does not run git here: .git/config sets `{k}`, which can make git start a program."
            ),
        })?;
        Ok(Repo {
            root,
            git_dir,
            common,
        })
    }

    /// Git for this checkout.
    pub fn git(&self) -> Git {
        Git::at(&self.git_dir).work_tree(&self.root)
    }
}

/// One line-ending setting of the person, read from their full git config: needed only to compare and update files in
/// their own checkout, which git wrote with these settings.
/// Security: reads one named key (runs nothing) and returns it only when it is one of the values git knows (CWE-20).
pub fn person_setting(repo: &Repo, key: &str, allowed: &[&str]) -> Option<String> {
    let mut cmd = Command::new("git");
    cmd.args(["config", "--get", key])
        .env("GIT_DIR", &repo.git_dir)
        .env_remove("GIT_CONFIG_PARAMETERS")
        .env_remove("GIT_CONFIG_COUNT")
        .current_dir(&repo.root);
    let r = run_capped(
        &mut cmd,
        &Limits {
            time: Duration::from_secs(10),
            output: 100,
            log: false,
            group: false,
            input: None,
        },
    )
    .ok()?;
    let v = String::from_utf8_lossy(&r.out).trim().to_ascii_lowercase();
    allowed.contains(&v.as_str()).then(|| format!("{key}={v}"))
}

/// A small real repository for tests: `main` with one commit, made without the person's config.
#[cfg(test)]
pub(crate) mod testing {
    use super::*;

    pub struct TestRepo {
        pub dir: PathBuf,
    }

    impl TestRepo {
        pub fn new(dir: PathBuf) -> TestRepo {
            std::fs::create_dir_all(&dir).unwrap();
            let t = TestRepo { dir };
            t.git(&["init", "-q", "-b", "main"]);
            t.commit("main", &[("a.txt", "a\n"), ("b.txt", "b\n")]);
            t
        }

        /// Runs git in the repository as a developer would, with fixed identity and no global config.
        pub fn git(&self, args: &[&str]) -> String {
            let o = Command::new("git")
                .args([
                    "-c",
                    "user.name=T",
                    "-c",
                    "user.email=t@example.invalid",
                    "-c",
                    "protocol.file.allow=always",
                ])
                .args(args)
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .current_dir(&self.dir)
                .output()
                .unwrap();
            assert!(
                o.status.success(),
                "git {args:?}: {}",
                String::from_utf8_lossy(&o.stderr)
            );
            String::from_utf8_lossy(&o.stdout).trim().to_string()
        }

        /// Writes files, commits them on the checked-out branch and returns the commit id.
        pub fn commit(&self, message: &str, files: &[(&str, &str)]) -> String {
            for (f, body) in files {
                let p = self.dir.join(f);
                std::fs::create_dir_all(p.parent().unwrap()).unwrap();
                std::fs::write(p, body).unwrap();
            }
            self.git(&["add", "-A"]);
            self.git(&["commit", "-q", "--allow-empty", "-m", message]);
            self.git(&["rev-parse", "HEAD"])
        }

        /// A commit on a fresh branch from `main`; `main` is checked out again afterwards.
        pub fn branch(&self, name: &str, files: &[(&str, &str)]) -> String {
            self.git(&["checkout", "-q", "-b", name, "main"]);
            let c = self.commit(name, files);
            self.git(&["checkout", "-q", "main"]);
            c
        }
    }
}

#[cfg(test)]
mod tests {
    use super::testing::TestRepo;
    use super::*;
    use crate::fsutil::test_dir;

    #[test]
    fn names_and_ids_are_closed_formats() {
        for ok in ["main", "claude/x-1", "release/1.2", "a_b"] {
            assert!(is_branch(ok), "{ok}");
        }
        for bad in [
            "", "-f", "a..b", "a/../b", "/a", "a/", "a//b", ".hidden", "a/.b", "x.lock", "a.",
            "a b", "a\nb", "a:b", "a~1", "a^", "@{-1}", "é", "a\\b",
        ] {
            assert!(!is_branch(bad), "{bad:?}");
        }
        assert!(is_oid(&"a".repeat(40)) && is_oid(&"0".repeat(64)));
        assert!(!is_oid(&"A".repeat(40)) && !is_oid(&"a".repeat(41)) && !is_oid("HEAD"));
    }

    #[test]
    fn verbatim_windows_paths_are_plain() {
        assert_eq!(
            plain_path(Path::new(r"\\?\C:\a b\c")),
            PathBuf::from(r"C:\a b\c")
        );
        assert_eq!(
            plain_path(Path::new(r"\\?\UNC\srv\s\x")),
            PathBuf::from(r"\\srv\s\x")
        );
        assert_eq!(plain_path(Path::new("/a/b")), PathBuf::from("/a/b"));
    }

    #[test]
    fn a_repository_and_its_worktree_share_one_name_and_planted_ones_are_refused() {
        let d = test_dir("git-open");
        let r = TestRepo::new(d.join("main repo"));
        std::fs::create_dir_all(r.dir.join("sub/deep")).unwrap();
        let main = Repo::open(&r.dir.join("sub/deep")).unwrap();
        assert_eq!(main.root, r.dir);
        r.git(&["worktree", "add", "-q", "-b", "w1", "../w1"]);
        let w = Repo::open(&d.join("w1")).unwrap();
        assert_eq!((&w.root, &w.common), (&d.join("w1"), &main.common));
        assert_ne!(w.git_dir, w.common);
        assert_eq!(
            w.git().commit_of("HEAD").unwrap(),
            main.git().commit_of("main").unwrap()
        );
        // A folder that borrows the worktree's git folder.
        let thief = d.join("thief");
        std::fs::create_dir(&thief).unwrap();
        std::fs::copy(d.join("w1/.git"), thief.join(".git")).unwrap();
        assert!(Repo::open(&thief).unwrap_err().contains("does not belong"));
        std::fs::write(thief.join(".git"), "gitdir: ../../../../etc\n").unwrap();
        assert!(Repo::open(&thief).is_err());
        assert!(Repo::open(Path::new("relative")).is_err());
        assert!(Repo::open(&d.join("nowhere")).is_err());
        // Config that starts programs, and a shallow clone.
        let cfg = r.dir.join(".git/config");
        let plain = std::fs::read_to_string(&cfg).unwrap();
        for bad in [
            "[core]\n\tfsmonitor = evil\n",
            "[filter \"x\"]\n\tsmudge = evil\n",
            "[merge \"x\"]\n\tdriver = evil\n",
            "[include]\n\tpath = x\n",
            "[core]\n\thooksPath = x\n",
            "[core]\n\tworktree = /\n",
        ] {
            std::fs::write(&cfg, format!("{plain}{bad}")).unwrap();
            assert!(
                Repo::open(&r.dir)
                    .unwrap_err()
                    .starts_with("NEXUS does not run git here"),
                "{bad}"
            );
            assert!(
                Repo::open(&d.join("w1")).is_err(),
                "the worktree reads the same config: {bad}"
            );
        }
        std::fs::write(&cfg, &plain).unwrap();
        std::fs::write(r.dir.join(".git/shallow"), "").unwrap();
        assert!(Repo::open(&r.dir).unwrap_err().contains("shallow"));
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn git_runs_without_hooks_network_or_the_parents_git_variables() {
        let d = test_dir("git-run");
        let r = TestRepo::new(d.join("r"));
        let g = Repo::open(&r.dir).unwrap().git();
        // Even a local path is a transport; it is off, and on with Net::On only https and ssh are.
        assert_ne!(
            g.run(&["ls-remote", &r.dir.to_string_lossy()], None)
                .unwrap()
                .0,
            0
        );
        assert_ne!(
            g.clone()
                .net(Net::On)
                .run(&["ls-remote", &r.dir.to_string_lossy()], None)
                .unwrap()
                .0,
            0
        );
        assert_eq!(r.git(&["ls-remote", "."]).lines().count(), 2);
        let c = g.command(&["status"]);
        let env: Vec<_> = c
            .get_envs()
            .filter(|(_, v)| v.is_some())
            .map(|(k, _)| k.to_string_lossy().into_owned())
            .collect();
        assert!(
            !env.iter().any(|k| k == "HOME"
                || k == "GIT_CONFIG_COUNT"
                || k == "GIT_EXTERNAL_DIFF"
                || k == "SSH_AUTH_SOCK"),
            "{env:?}"
        );
        #[cfg(unix)]
        {
            crate::fsutil::test_script(
                &r.dir.join(".git/hooks/reference-transaction"),
                "#!/bin/sh\ntouch ../hook-ran\n",
            );
            let oid = g.commit_of("main").unwrap().unwrap();
            g.text(&["update-ref", "refs/heads/x", &oid]).unwrap();
            assert!(!d.join("hook-ran").exists() && !r.dir.join("hook-ran").exists());
        }
        // Names that are no commits, and an option in disguise.
        assert_eq!(g.commit_of("nope").unwrap(), None);
        assert_eq!(g.commit_of("--all").unwrap(), None);
        assert!(version().unwrap() >= (2, 0));
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn a_process_that_never_ends_floods_or_leaves_children_is_bounded() {
        let sh = |s: &str, time: u64, log: bool| {
            let mut c = Command::new("sh");
            c.args(["-c", s]);
            let l = Limits {
                time: Duration::from_millis(time),
                output: 1_000,
                log,
                group: true,
                input: None,
            };
            run_capped(&mut c, &l).unwrap()
        };
        let t = Instant::now();
        // The shell starts a child that holds the output open, and waits for it.
        let r = sh("echo first; sleep 300 & wait", 300, true);
        assert!(r.status.is_none() && r.out == b"first\n");
        // The shell ends at once, its child does not.
        let r = sh("sleep 300 & echo done", 5_000, true);
        assert!(r.status.unwrap().success() && r.out == b"done\n");
        assert!(t.elapsed() < Duration::from_secs(20), "{:?}", t.elapsed());
        let r = sh("yes | head -c 5000000; echo END", 20_000, true);
        assert!(r.cut && r.out.len() == 1_000 && r.out.ends_with(b"END\n"));
        let r = sh("echo START; yes | head -c 5000000", 20_000, false);
        assert!(r.cut && r.out.len() == 1_000 && r.out.starts_with(b"START\n"));
        assert!(r.status.unwrap().success());
        // Input is passed on, also when the program does not read it.
        let mut c = Command::new("cat");
        let big = vec![b'x'; 300_000];
        let l = |input| Limits {
            time: Duration::from_secs(10),
            output: 1 << 20,
            log: false,
            group: false,
            input: Some(input),
        };
        assert_eq!(run_capped(&mut c, &l(&big)).unwrap().out.len(), 300_000);
        assert!(run_capped(&mut Command::new("true"), &l(&big))
            .unwrap()
            .status
            .unwrap()
            .success());
        assert!(run_capped(&mut Command::new("no-such-program-here"), &l(b"")).is_err());
    }
}
