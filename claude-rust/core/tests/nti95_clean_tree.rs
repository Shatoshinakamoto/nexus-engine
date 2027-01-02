//! NTI-95: the clean-tree check against real repositories made by real git.
//!
//! Purpose: `command_risk_in` keeps `git checkout .`, `git restore .`, `git reset --hard` and `git clean -f` normal
//! only when git itself would change nothing. These tests build scratch repositories with the installed git (index
//! versions 2 and 4, packed objects and refs, split index, skip-worktree, intent-to-add, submodule entries,
//! SHA-256 ids, links, staged and unstaged edits, racy timestamps, operations in progress) and check the tier for
//! each. When the check answers "normal", the test also runs the command and verifies that no file changed, so a
//! wrong "normal" fails here instead of losing someone's work.
//! Security: git runs only on folders these tests just created, with a cleared environment, an empty HOME and no
//! system config (no user or system setting, hook or filter applies; CWE-94).
//! Unix only, like the check itself: on Windows no folder is ever called clean. The test
//! `without_unix_stat_fields_no_folder_is_called_clean` in src/git_index.rs covers that side.
//! Dependencies: claude-rust-core, libc (set a link's own timestamp), the system git (tests skip without it).
#![cfg(unix)]

use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, SystemTime};

use claude_rust_core::command_risk::{command_risk_in, CommandRisk};

/// A scratch repository.
struct Repo(PathBuf);

impl Repo {
    /// git with a fixed argument list and a cleared environment. Returns stdout, or None when git failed.
    fn git(&self, args: &[&str]) -> Option<String> {
        let o = Command::new("git")
            .args(args)
            .current_dir(&self.0)
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env("HOME", &self.0)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_AUTHOR_NAME", "nti95")
            .env("GIT_AUTHOR_EMAIL", "nti95@invalid")
            .env("GIT_COMMITTER_NAME", "nti95")
            .env("GIT_COMMITTER_EMAIL", "nti95@invalid")
            .env("LC_ALL", "C")
            .output()
            .ok()?;
        o.status
            .success()
            .then(|| String::from_utf8_lossy(&o.stdout).into_owned())
    }
    fn ok(&self, args: &[&str]) -> String {
        self.git(args)
            .unwrap_or_else(|| panic!("git {args:?} failed in {}", self.0.display()))
    }
    fn write(&self, rel: &str, text: &str) {
        let p = self.0.join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(&p, text).unwrap();
    }
    /// Moves a path's modification time one hour back, without following a link (keeps entries out of git's
    /// "racy" second; the change time becomes now, before git records it).
    fn age(&self, rel: &str) {
        let c = std::ffi::CString::new(self.0.join(rel).as_os_str().as_encoded_bytes()).unwrap();
        let t = SystemTime::now() - Duration::from_secs(3600);
        let secs = t.duration_since(SystemTime::UNIX_EPOCH).unwrap().as_secs() as libc::time_t;
        let ts = [
            libc::timespec {
                tv_sec: secs,
                tv_nsec: 0,
            },
            libc::timespec {
                tv_sec: secs,
                tv_nsec: 0,
            },
        ];
        // SAFETY: valid NUL-terminated path, two timespecs, flags without side effects.
        let rc = unsafe { libc::utimensat(libc::AT_FDCWD, c.as_ptr(), ts.as_ptr(), libc::AT_SYMLINK_NOFOLLOW) };
        assert_eq!(rc, 0, "utimensat {rel}");
    }
    fn tier(&self, cmd: &str) -> CommandRisk {
        self.tier_in(cmd, &self.0)
    }
    fn tier_in(&self, cmd: &str, root: &Path) -> CommandRisk {
        let argv: Vec<String> = cmd.split_whitespace().map(str::to_string).collect();
        command_risk_in(&argv, root)
    }
    /// Every file under the tree (not `.git`) with its bytes, for before/after comparisons.
    fn snapshot(&self) -> Vec<(PathBuf, Vec<u8>)> {
        let mut out = Vec::new();
        let mut stack = vec![self.0.clone()];
        while let Some(d) = stack.pop() {
            for e in std::fs::read_dir(&d).unwrap() {
                let e = e.unwrap();
                let p = e.path();
                if p == self.0.join(".git") {
                    continue;
                }
                let ft = e.file_type().unwrap();
                if ft.is_dir() {
                    stack.push(p);
                } else if ft.is_symlink() {
                    out.push((
                        p.clone(),
                        std::fs::read_link(&p).unwrap().into_os_string().into_encoded_bytes(),
                    ));
                } else {
                    out.push((p.clone(), std::fs::read(&p).unwrap()));
                }
            }
        }
        out.sort();
        out
    }
    /// Asserts `cmd` is normal here, runs it, and asserts that no file changed (the check's promise).
    fn normal_and_harmless(&self, cmd: &str) {
        assert_eq!(self.tier(cmd), CommandRisk::Normal, "{cmd} in {}", self.0.display());
        let before = self.snapshot();
        let args: Vec<&str> = cmd.split_whitespace().skip(1).collect();
        self.ok(&args);
        assert_eq!(self.snapshot(), before, "{cmd} changed files");
    }
    fn destructive(&self, cmd: &str) {
        assert!(
            matches!(self.tier(cmd), CommandRisk::Destructive(_)),
            "{cmd} in {}: {:?}",
            self.0.display(),
            self.tier(cmd)
        );
    }
}

impl Drop for Repo {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn git_available() -> bool {
    Command::new("git")
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success())
}

/// A committed repository: a.txt, b.txt, empty.txt, src/c.txt, src/deep/d.sh (executable), link -> a.txt.
fn repo(name: &str, init: &[&str]) -> Repo {
    let dir = std::env::temp_dir().join(format!("nti95-{name}-{}-{}", std::process::id(), name.len()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let r = Repo(dir);
    let mut a = vec!["init", "-q", "-b", "main"];
    a.extend_from_slice(init);
    r.ok(&a);
    r.write("a.txt", "alpha\n");
    r.write("b.txt", "beta\n");
    r.write("empty.txt", "");
    r.write("src/c.txt", "gamma\n");
    r.write("src/deep/d.sh", "echo d\n");
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(r.0.join("src/deep/d.sh"), std::fs::Permissions::from_mode(0o755)).unwrap();
    std::os::unix::fs::symlink("a.txt", r.0.join("link")).unwrap();
    for f in ["a.txt", "b.txt", "empty.txt", "src/c.txt", "src/deep/d.sh", "link"] {
        r.age(f);
    }
    r.ok(&["add", "."]);
    r.ok(&["commit", "-q", "-m", "init"]);
    r
}

macro_rules! need_git {
    () => {
        if !git_available() {
            eprintln!("git not available: skipped");
            return;
        }
    };
}

#[test]
fn a_clean_tree_keeps_the_no_op_forms_normal_and_they_change_nothing() {
    need_git!();
    let r = repo("clean", &[]);
    for cmd in [
        "git checkout .",
        "git checkout -- .",
        "git checkout -q -- src",
        "git checkout a.txt",
        "git checkout a.txt src/deep",
        "git checkout HEAD -- .",
        "git checkout HEAD .",
        "git restore .",
        "git restore --worktree -- src",
        "git restore -SW .",
        "git reset --hard",
        "git reset --hard HEAD",
        "git reset -q --hard",
        "git clean -fd",
        "git clean -ffdx",
    ] {
        r.normal_and_harmless(cmd);
    }
    // Through a wrapper the same folder applies.
    assert_eq!(r.tier("nice git checkout ."), CommandRisk::Normal);
    // Forms that move the branch, force, or point git elsewhere keep their tier.
    for cmd in [
        "git reset --hard HEAD~1",
        "git reset --hard origin/main",
        "git checkout -f main",
        "git -C . checkout .",
        "git --work-tree=. checkout .",
        "git checkout -- *.txt",
        "git checkout -- new.txt",
        "git restore --source=HEAD~1 .",
        "git clean -f -e keep",
        "git clean -d",
    ] {
        r.destructive(cmd);
    }
    // A sub-folder of the repository is not its top: no answer from there.
    match r.tier_in("git checkout .", &r.0.join("src")) {
        CommandRisk::Destructive(_) => {}
        t => panic!("from a sub-folder: {t:?}"),
    }
}

#[test]
fn edits_untracked_files_and_staged_work_are_still_flagged() {
    need_git!();
    let r = repo("dirty", &[]);
    r.write("a.txt", "alpha edited\n");
    for cmd in [
        "git checkout .",
        "git checkout a.txt",
        "git restore .",
        "git reset --hard",
        "git checkout HEAD -- .",
    ] {
        r.destructive(cmd);
    }
    // Files the command does not name are judged on their own.
    r.normal_and_harmless("git checkout b.txt src");
    // Staged work: the work tree equals the index, so restoring from the index changes nothing; anything that
    // reads HEAD would throw the staged edit away.
    r.ok(&["add", "a.txt"]);
    r.age("a.txt");
    r.ok(&["update-index", "--really-refresh"]);
    for cmd in ["git reset --hard", "git checkout HEAD -- .", "git restore -SW ."] {
        r.destructive(cmd);
    }
    // An untracked file or an ignored one: clean is flagged (ignore rules are not read: fail closed).
    let u = repo("untracked", &[]);
    u.write("new.txt", "untracked work\n");
    u.destructive("git clean -f");
    u.destructive("git clean -fdx");
    u.normal_and_harmless("git checkout .");
    let g = repo("ignored", &[]);
    g.write("build/out.bin", "x");
    g.write(".gitignore", "build/\n");
    g.age(".gitignore");
    g.ok(&["add", ".gitignore"]);
    g.ok(&["commit", "-q", "-m", "ignore"]);
    g.destructive("git clean -fd");
    // A deleted file, an executable bit and a type change count as changes.
    let d = repo("deleted", &[]);
    std::fs::remove_file(d.0.join("b.txt")).unwrap();
    d.destructive("git checkout .");
    let x = repo("mode", &[]);
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(x.0.join("a.txt"), std::fs::Permissions::from_mode(0o755)).unwrap();
    x.destructive("git checkout a.txt");
}

#[test]
fn index_versions_packs_and_packed_refs_are_read() {
    need_git!();
    let v4 = repo("v4", &[]);
    v4.ok(&["update-index", "--index-version", "4"]);
    v4.normal_and_harmless("git checkout .");
    v4.ok(&["read-tree", "HEAD"]); // rebuilds the cache tree after the rewrite
    v4.ok(&["update-index", "--really-refresh"]);
    v4.normal_and_harmless("git reset --hard");
    let p = repo("packed", &[]);
    p.ok(&["gc", "-q"]);
    assert!(!p.0.join(".git/refs/heads/main").exists(), "gc packed the refs");
    assert!(
        std::fs::read_dir(p.0.join(".git/objects/pack")).unwrap().count() >= 2,
        "gc wrote a pack"
    );
    p.normal_and_harmless("git reset --hard");
    p.normal_and_harmless("git checkout HEAD -- .");
    // Detached HEAD.
    p.ok(&["checkout", "-q", "--detach"]);
    p.normal_and_harmless("git reset --hard");
}

/// A named change made to a fresh repository before its tier is checked.
type Setup = Box<dyn Fn(&Repo)>;

#[test]
fn unusual_repositories_answer_no() {
    need_git!();
    let cases: Vec<(&str, Setup)> = vec![
        (
            "split",
            Box::new(|r: &Repo| {
                r.ok(&["update-index", "--split-index"]);
            }),
        ),
        (
            "skipwt",
            Box::new(|r: &Repo| {
                r.ok(&["update-index", "--skip-worktree", "b.txt"]);
            }),
        ),
        (
            "assume",
            Box::new(|r: &Repo| {
                r.ok(&["update-index", "--assume-unchanged", "b.txt"]);
            }),
        ),
        (
            "ita",
            Box::new(|r: &Repo| {
                r.write("n.txt", "x");
                r.ok(&["add", "-N", "n.txt"]);
            }),
        ),
        (
            "gitlink",
            Box::new(|r: &Repo| {
                let head = r.ok(&["rev-parse", "HEAD"]);
                r.ok(&[
                    "update-index",
                    "--add",
                    "--cacheinfo",
                    &format!("160000,{},sub", head.trim()),
                ]);
            }),
        ),
        (
            "worktree",
            Box::new(|r: &Repo| {
                r.ok(&["config", "core.worktree", "/nonexistent-nti95"]);
            }),
        ),
        (
            "merging",
            Box::new(|r: &Repo| {
                let head = r.ok(&["rev-parse", "HEAD"]);
                std::fs::write(r.0.join(".git/MERGE_HEAD"), head).unwrap();
            }),
        ),
        (
            "locked",
            Box::new(|r: &Repo| {
                std::fs::write(r.0.join(".git/index.lock"), "").unwrap();
            }),
        ),
        (
            "racy",
            Box::new(|r: &Repo| {
                // The index written in the same second as a file's last change: git would re-read it.
                let md = std::fs::metadata(r.0.join("a.txt")).unwrap();
                let f = std::fs::File::options()
                    .write(true)
                    .open(r.0.join(".git/index"))
                    .unwrap();
                f.set_modified(md.modified().unwrap()).unwrap();
            }),
        ),
        (
            "linkdir",
            Box::new(|r: &Repo| {
                std::fs::rename(r.0.join("src"), r.0.join("src-real")).unwrap();
                std::os::unix::fs::symlink("src-real", r.0.join("src")).unwrap();
            }),
        ),
        (
            "gitfile",
            Box::new(|r: &Repo| {
                std::fs::rename(r.0.join(".git"), r.0.join("real-git")).unwrap();
                std::fs::write(r.0.join(".git"), "gitdir: real-git\n").unwrap();
            }),
        ),
    ];
    for (name, setup) in cases {
        let r = repo(name, &[]);
        setup(&r);
        // A racy timestamp only matters to commands that compare file contents; clean only looks for untracked files.
        let cmds: &[&str] = if name == "racy" {
            &["git checkout .", "git reset --hard"]
        } else {
            &["git checkout .", "git reset --hard", "git clean -fd"]
        };
        for &cmd in cmds {
            match r.tier(cmd) {
                CommandRisk::Destructive(_) => {}
                t => panic!("{name}: {cmd} -> {t:?}"),
            }
        }
    }
    // SHA-256 repositories (object ids this parser does not read), when the installed git can make one.
    let dir = std::env::temp_dir().join(format!("nti95-sha256-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let s = Repo(dir);
    if s.git(&["init", "-q", "--object-format=sha256"]).is_some() {
        s.write("a.txt", "a\n");
        s.age("a.txt");
        s.ok(&["add", "."]);
        s.ok(&["commit", "-q", "-m", "x"]);
        s.destructive("git checkout .");
    }
}

#[test]
fn an_unborn_branch_has_no_head_to_compare() {
    need_git!();
    let dir = std::env::temp_dir().join(format!("nti95-unborn-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let r = Repo(dir);
    r.ok(&["init", "-q"]);
    r.write("a.txt", "a\n");
    r.age("a.txt");
    r.ok(&["add", "."]);
    r.destructive("git reset --hard");
    r.normal_and_harmless("git checkout .");
}
