//! Tests of crate::agent_worktrees with real git in temporary folders (SHP-3).
//!
//! Security checks covered: no work is lost without a fresh report (CWE-367), hostile ids, names, records and swapped
//! folders are refused (CWE-22, CWE-59, CWE-88), a folder that is something else now is never touched, no hook runs
//! (CWE-829), the limits hold (CWE-400), an agent that works there stops the removal.

use super::*;
use crate::fsutil::test_dir;
use crate::git_run::testing::TestRepo;

const A: &str = "th_00000000000000aa";

fn setup(tag: &str) -> (TestRepo, AgentWorktrees) {
    let d = test_dir(tag);
    std::fs::create_dir_all(&d).unwrap();
    let d = std::fs::canonicalize(d).unwrap();
    let r = TestRepo::new(d.join("repo"));
    let w = AgentWorktrees::open(&d.join("develop"), &r.dir).unwrap();
    (r, w)
}

fn at(folder: &Path) -> TestRepo {
    TestRepo {
        dir: folder.to_path_buf(),
    }
}

#[test]
fn a_worktree_lives_and_ends_without_losing_work() {
    let (r, w) = setup("wt-life");
    // A hook of the repository must not run.
    let hook = r.dir.join(".git/hooks/post-checkout");
    std::fs::create_dir_all(hook.parent().unwrap()).unwrap();
    let ran = r.dir.with_file_name("hook-ran");
    std::fs::write(&hook, format!("#!/bin/sh\ntouch '{}'\n", ran.display())).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&hook, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    r.commit("ignore", &[(".gitignore", "out/\n.env\n")]);
    let t = w.create("Builder One!", None, None, Some(A)).unwrap();
    assert_eq!(
        (t.branch.as_str(), t.state),
        ("agent/builder-one", State::Ready)
    );
    assert!(t.folder.join("a.txt").is_file() && !t.folder.starts_with(&r.dir));
    assert_eq!(w.folder_of(A).unwrap(), t.folder);
    // Opened from inside the worktree it is the same store.
    let inner = AgentWorktrees::open(&w.develop_dir, &t.folder).unwrap();
    assert_eq!(inner.list().len(), 1);
    assert_eq!(
        folders_of(&w.develop_dir, &[r.dir.to_string_lossy().into()], A),
        [t.folder.to_string_lossy()]
    );

    assert!(w.report(&t.id).unwrap().is_clean());
    let own = at(&t.folder);
    own.commit("work", &[("work.txt", "x\n")]);
    std::fs::write(t.folder.join("new.txt"), "n\n").unwrap();
    std::fs::write(t.folder.join("a.txt"), "changed\n").unwrap();
    std::fs::write(t.folder.join(".env"), "A=1\n").unwrap();
    std::fs::create_dir_all(t.folder.join("out/deep")).unwrap();
    std::fs::write(t.folder.join("out/deep/x"), "x").unwrap();
    let rep = w.report(&t.id).unwrap();
    assert_eq!(rep.uncommitted.names, ["a.txt", "new.txt"]);
    assert_eq!(rep.ignored.names, [".env", "out/"]);
    assert!(
        rep.only_here.count == 1 && rep.only_here.names[0].ends_with("work"),
        "{rep:?}"
    );
    assert_eq!(rep.detached.count, 0);

    // Work that came after the report stops the removal, and so does an agent that holds a path there.
    std::fs::write(t.folder.join("new.txt"), "more\n").unwrap();
    assert!(w
        .remove(&t.id, &rep.token, true)
        .unwrap_err()
        .contains("changed"));
    let locks = PathLocks::open(&w.develop_dir, &t.folder).unwrap();
    let ask = ClaimReq {
        paths: vec!["a.txt".into()],
        ..Default::default()
    };
    locks.claim(&Who::Agent(A.into()), &ask).unwrap();
    let rep = w.report(&t.id).unwrap();
    assert!(w
        .remove(&t.id, &rep.token, true)
        .unwrap_err()
        .contains("agent is working"));
    locks.release(&Who::Agent(A.into()), None, &[]).unwrap();
    assert!(t.folder.join("new.txt").is_file());

    assert!(!w.remove(&t.id, &rep.token, false).unwrap());
    assert!(!t.folder.exists() && w.list().is_empty());
    assert!(r
        .git(&["log", "--format=%s", "agent/builder-one"])
        .starts_with("work"));
    assert!(!ran.exists(), "a hook ran");
}

#[test]
fn commits_on_no_branch_and_deleted_branches_are_counted() {
    let (r, w) = setup("wt-detached");
    let t = w.create("x", Some("topic/x"), None, None).unwrap();
    let own = at(&t.folder);
    own.git(&["checkout", "-q", "--detach"]);
    own.commit("adrift", &[("c.txt", "c\n")]);
    let rep = w.report(&t.id).unwrap();
    assert!(
        rep.detached.count == 1 && rep.only_here.count == 0,
        "{rep:?}"
    );
    own.git(&["checkout", "-q", "topic/x"]);
    let rep = w.report(&t.id).unwrap();
    assert!(w.remove(&t.id, &rep.token, true).unwrap());
    assert_eq!(r.git(&["branch", "--list", "topic/*"]), "");
}

#[test]
fn hostile_names_records_and_folders_are_refused() {
    let (r, w) = setup("wt-hostile");
    for (name, branch, from, thread) in [
        ("", None, None, None),
        ("a", Some("-f"), None, None),
        ("a", Some("../x"), None, None),
        ("a", Some("main"), None, None),
        ("a", None, Some("--all"), None),
        ("a", None, Some("nothing"), None),
        ("a", None, None, Some("run_00000000000000aa")),
        ("a", None, None, Some("th_../../x")),
    ] {
        assert!(
            w.create(name, branch, from, thread).is_err(),
            "{name} {branch:?} {from:?} {thread:?}"
        );
    }
    assert!(w.list().is_empty() && r.git(&["worktree", "list"]).lines().count() == 1);
    for id in [
        "",
        "..",
        "../x-00000000",
        "x",
        "x-0000000g",
        "X-00000000",
        "-00000000",
    ] {
        assert!(
            w.get(id).is_err() && w.report(id).is_err() && w.remove(id, "", true).is_err(),
            "{id}"
        );
    }

    // A record that names another branch as an option, or a copy under another id, does not exist for NEXUS.
    let t = w.create("one", None, None, None).unwrap();
    let text = std::fs::read_to_string(w.file(&t.id)).unwrap();
    std::fs::write(w.file("two-00000000"), &text).unwrap();
    std::fs::write(
        w.file("bad-00000000"),
        text.replace(&t.id, "bad-00000000")
            .replace("agent/one", "--force"),
    )
    .unwrap();
    assert_eq!(w.list().len(), 1);

    // The folder was swapped for a link to somebody's files.
    let rep = w.report(&t.id).unwrap();
    let kept = t.folder.with_extension("kept");
    std::fs::rename(&t.folder, &kept).unwrap();
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(&r.dir, &t.folder).unwrap();
        assert_eq!(w.get(&t.id).unwrap().state, State::Damaged);
        assert!(w.remove(&t.id, &rep.token, true).is_err() && r.dir.join("a.txt").is_file());
        std::fs::remove_file(&t.folder).unwrap();
    }
    // Another repository in its place.
    TestRepo::new(t.folder.clone());
    assert_eq!(w.get(&t.id).unwrap().state, State::Damaged);
    assert!(w.report(&t.id).is_err() && w.folder_of(&t.id).is_err());
    std::fs::remove_dir_all(&t.folder).unwrap();

    // Gone, and half removed: both can be finished.
    assert_eq!(w.get(&t.id).unwrap().state, State::Missing);
    std::fs::create_dir_all(t.folder.join("rest")).unwrap();
    std::fs::write(t.folder.join("rest/file"), "x").unwrap();
    let old = w.report(&t.id).unwrap();
    assert_eq!(
        (old.worktree.state, old.uncommitted.names.clone()),
        (State::Leftover, vec!["rest/file".to_string()])
    );
    assert!(w.remove(&t.id, &rep.token, false).is_err());
    w.remove(&t.id, &old.token, false).unwrap();
    assert!(!t.folder.exists() && w.list().is_empty());
    let u = w.create("gone", None, None, None).unwrap();
    std::fs::remove_dir_all(&u.folder).unwrap();
    w.remove(&u.id, &w.report(&u.id).unwrap().token, true)
        .unwrap();
    assert_eq!(r.git(&["worktree", "list"]).lines().count(), 1);
}

#[test]
fn a_thread_owns_one_and_the_limit_holds() {
    let (_r, w) = setup("wt-cap");
    w.create("a", None, None, Some(A)).unwrap();
    assert!(w
        .create("b", None, None, Some(A))
        .unwrap_err()
        .contains("already"));
    // Records alone count, so that the test does not make 32 checkouts.
    let one = std::fs::read_to_string(w.file(&w.list()[0].id)).unwrap();
    let id = w.list()[0].id.clone();
    for i in 1..MAX_WORKTREES {
        let other = format!("x-{i:08x}");
        std::fs::write(w.file(&other), one.replace(&id, &other).replace(A, "")).unwrap();
    }
    assert!(w.create("c", None, None, None).unwrap_err().contains("32"));
}

#[test]
fn names_become_safe_folders() {
    for (name, want) in [
        ("Builder One!", "builder-one"),
        ("../..", "agent"),
        ("été ü", "t"),
        ("a--b", "a-b"),
    ] {
        assert_eq!(slug(name), want);
    }
    assert!(slug(&"x".repeat(99)).len() == 32);
}
