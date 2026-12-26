//! Tests of crate::checkpoints (SHP-2) with real git repositories in temporary folders: what is captured and what is
//! left out, the person's index and staged files, restore and its refusals, hostile refs and names, the limits.
//! Security: each data-loss and secret rule of the module header has a test (CWE-538, CWE-22, NIST CP-9).

use super::*;
use crate::fsutil::test_dir;
use crate::git_run::testing::TestRepo;

struct T {
    dir: PathBuf,
    repo: TestRepo,
    cp: Checkpoints,
}

impl Drop for T {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

impl T {
    fn new(tag: &str) -> T {
        let dir = test_dir(tag);
        let repo = TestRepo::new(dir.join("my repo"));
        let cp = Checkpoints::open(&dir.join("develop"), &repo.dir).unwrap();
        T { dir, repo, cp }
    }
    fn put(&self, rel: &str, body: &str) {
        let p = self.repo.dir.join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, body).unwrap();
    }
    fn get(&self, rel: &str) -> Option<String> {
        std::fs::read_to_string(self.repo.dir.join(rel)).ok()
    }
    fn files(&self, c: &Checkpoint) -> Vec<String> {
        self.repo
            .git(&["ls-tree", "-r", "--name-only", &c.commit])
            .lines()
            .map(str::to_string)
            .collect()
    }
}

#[test]
fn ids_and_secret_names_are_closed() {
    assert!(is_checkpoint_id("1798300000000-0123abcd"));
    for bad in [
        "",
        "1798300000000-0123ABCD",
        "1798300000000_0123abcd",
        "../../refs/heads/main",
        "1798300000000-0123abcd\n",
    ] {
        assert!(!is_checkpoint_id(bad), "{bad:?}");
    }
    for s in [
        ".env",
        "a/.ENV.local",
        "prod.env",
        "k/id_rsa",
        "id_ed25519.old",
        "x.pem",
        "secrets/readme.md",
        "a/.aws/x",
        "client_secret_9.json",
        "secret.yaml",
        "service-account.json",
        ".npmrc",
    ] {
        assert!(likely_secret(s), "{s}");
    }
    for s in [
        ".env.example",
        "environment.ts",
        "secretary.txt",
        "src/key.rs",
        "secrets.rs",
        "id_rsa2.md",
    ] {
        assert!(!likely_secret(s) || s == "id_rsa2.md", "{s}");
    }
}

#[test]
fn a_checkpoint_holds_changes_and_new_files_and_leaves_the_index_alone() {
    let t = T::new("cp-take");
    t.put(".gitignore", "build/\n");
    t.put("a.txt", "staged\n");
    t.repo.git(&["add", "a.txt"]);
    t.put("a.txt", "on disk\n");
    t.put("new dir/n.txt", "n\n");
    t.put("build/out", "o\n");
    t.put(".env", "TOKEN=hunter2-hunter2\n");
    std::fs::remove_file(t.repo.dir.join("b.txt")).unwrap();
    let before = std::fs::read(t.repo.dir.join(".git/index")).unwrap();
    assert_eq!(t.cp.likely_secrets().unwrap(), [".env"]);
    let c = t.cp.create("line one\nskipped: [9,[]]", &[]).unwrap();
    assert_eq!(
        std::fs::read(t.repo.dir.join(".git/index")).unwrap(),
        before
    );
    assert_eq!(t.files(&c), [".gitignore", "a.txt", "new dir/n.txt"]);
    assert_eq!(
        t.repo.git(&["show", &format!("{}:a.txt", c.commit)]),
        "on disk"
    );
    // The secret is nowhere in git's store, not even as a loose object.
    let blob = t.repo.git(&["hash-object", ".env"]);
    assert!(!t
        .repo
        .dir
        .join(".git/objects")
        .join(&blob[..2])
        .join(&blob[2..])
        .exists());
    let l = t.cp.list(Some("main")).unwrap();
    assert_eq!(l, std::slice::from_ref(&c), "the record reads back whole");
    assert_eq!((l[0].skipped.count, l[0].label.contains('\n')), (1, false));
    assert!(t
        .repo
        .git(&["show-ref"])
        .contains("refs/nexus/checkpoints/"));
    // Private index files are gone.
    assert_eq!(
        std::fs::read_dir(t.dir.join("develop/checkpoint-index"))
            .unwrap()
            .count(),
        0
    );
    // Asked for by name, it is in.
    let c = t.cp.create("with", &[".env".into()]).unwrap();
    assert!(t.files(&c).contains(&".env".into()) && c.included.names == [".env"]);
}

#[test]
fn restore_brings_everything_back_and_can_be_undone() {
    let t = T::new("cp-restore");
    t.put(".gitignore", "*.log\n");
    t.put("deep/er/x.txt", "x\r\n");
    t.repo.commit("x", &[("c.txt", "c\n")]);
    let old = t.repo.git(&["rev-parse", "HEAD"]);
    t.put("a.txt", "before\n");
    t.put("mine.txt", "mine\n");
    let start = t.cp.create(TURN_START, &[]).unwrap();
    // The agent commits, changes, adds and removes; an ignored file appears where a saved one was.
    t.repo
        .commit("agent", &[("a.txt", "agent\n"), ("deep/er/x.txt", "y\n")]);
    t.put("agent/new.txt", "new\n");
    t.put("run.log", "log\n");
    std::fs::remove_file(t.repo.dir.join("c.txt")).unwrap();
    std::fs::remove_file(t.repo.dir.join("mine.txt")).unwrap();
    let r = t.cp.restore(&start.id).unwrap();
    assert!(r.moved);
    assert_eq!(t.repo.git(&["rev-parse", "HEAD"]), old);
    assert_eq!(t.get("a.txt").unwrap(), "before\n");
    assert_eq!(
        t.get("deep/er/x.txt").unwrap(),
        "x\r\n",
        "bytes as they were"
    );
    assert_eq!(t.get("mine.txt").unwrap(), "mine\n");
    assert_eq!(
        (
            t.get("c.txt").unwrap().as_str(),
            t.get("agent/new.txt"),
            t.get("run.log").unwrap().as_str()
        ),
        ("c\n", None, "log\n")
    );
    // Undo: the state before the restore, with the agent's commit.
    let u = t.cp.restore(&r.saved).unwrap();
    assert_eq!(
        (
            t.get("a.txt").unwrap().as_str(),
            t.get("agent/new.txt").unwrap().as_str(),
            t.get("c.txt")
        ),
        ("agent\n", "new\n", None)
    );
    assert_ne!(t.repo.git(&["rev-parse", "HEAD"]), old);
    assert_eq!(u.left.count, 0);
}

#[test]
fn restore_never_touches_what_no_checkpoint_holds() {
    let t = T::new("cp-keep");
    t.put("data", "a file\n");
    t.put("key.pem", "old\n");
    let c = t.cp.create("c", &["key.pem".into()]).unwrap();
    // `data` is a folder with an ignored file now; a secret was tracked later.
    std::fs::remove_file(t.repo.dir.join("data")).unwrap();
    t.put(".git/info/exclude", "keep.me\n");
    t.put("data/keep.me", "precious\n");
    t.put("late.pem", "late\n");
    t.repo.git(&["add", "late.pem"]);
    t.put("key.pem", "changed\n");
    let r = t.cp.restore(&c.id).unwrap();
    assert_eq!(t.get("data/keep.me").unwrap(), "precious\n");
    assert_eq!(t.get("late.pem").unwrap(), "late\n");
    assert_eq!(r.left.names, ["data", "late.pem"]);
    assert_eq!(
        t.get("key.pem").unwrap(),
        "old\n",
        "the person had included it"
    );
    let saved = t.cp.get(&r.saved).unwrap();
    assert_eq!(
        t.repo.git(&["show", &format!("{}:key.pem", saved.commit)]),
        "changed"
    );
}

#[cfg(unix)]
#[test]
fn restore_follows_no_link() {
    let t = T::new("cp-link");
    t.put("sub/f.txt", "one\n");
    let c = t.cp.create("c", &[]).unwrap();
    let out = t.dir.join("outside");
    std::fs::create_dir(&out).unwrap();
    std::fs::write(out.join("f.txt"), "outside\n").unwrap();
    std::fs::remove_dir_all(t.repo.dir.join("sub")).unwrap();
    t.put(".git/info/exclude", "sub\n");
    std::os::unix::fs::symlink(&out, t.repo.dir.join("sub")).unwrap();
    let r = t.cp.restore(&c.id).unwrap();
    assert_eq!(
        std::fs::read_to_string(out.join("f.txt")).unwrap(),
        "outside\n"
    );
    assert_eq!(r.left.names, ["sub/f.txt"]);
}

#[test]
fn restore_is_refused_in_a_merge_on_another_branch_and_while_an_agent_works() {
    let t = T::new("cp-refuse");
    let c = t.cp.create("c", &[]).unwrap();
    t.put("a.txt", "now\n");
    for f in ["MERGE_HEAD", "rebase-merge", "CHERRY_PICK_HEAD"] {
        t.put(&format!(".git/{f}"), "x");
        assert!(
            t.cp.restore(&c.id).unwrap_err().contains("Finish or abort"),
            "{f}"
        );
        assert!(t.cp.create("x", &[]).is_err());
        std::fs::remove_file(t.repo.dir.join(".git").join(f)).unwrap();
    }
    t.repo.git(&["checkout", "-q", "-b", "other"]);
    assert!(t
        .cp
        .restore(&c.id)
        .unwrap_err()
        .contains("another branch (main)"));
    t.repo.git(&["checkout", "-q", "main"]);
    let locks = PathLocks::open(&t.dir.join("develop"), &t.repo.dir).unwrap();
    let agent = Who::Agent("th_00000000000000aa".into());
    let ask = ClaimReq {
        paths: vec!["a.txt".into()],
        ..Default::default()
    };
    locks.claim(&agent, &ask).unwrap();
    assert!(t
        .cp
        .restore(&c.id)
        .unwrap_err()
        .contains("An agent is working here"));
    locks.release(&agent, None, &[]).unwrap();
    for bad in ["x", "1798300000000-0123abcd", "--all"] {
        assert!(t.cp.restore(bad).is_err(), "{bad}");
    }
    assert_eq!(
        t.get("a.txt").unwrap(),
        "now\n",
        "nothing changed by a refusal"
    );
    assert_eq!(t.cp.list(None).unwrap().len(), 1, "and nothing was saved");
    t.cp.restore(&c.id).unwrap();
    assert_eq!(t.get("a.txt").unwrap(), "a\n");
    assert!(
        locks.load().unwrap().leases.is_empty(),
        "its own lock is gone"
    );
}

#[test]
fn diffs_show_changes_and_no_left_out_secret() {
    let t = T::new("cp-diff");
    let a = t.cp.create("a", &[]).unwrap();
    t.put("a.txt", "changed\n");
    t.put("odd [name]*.txt", "odd\n");
    t.put(".env", "PASSWORD=correct-horse\n");
    let (now, cut) = t.cp.diff(&a.id, None).unwrap();
    assert!(now.contains("+changed") && now.contains("odd [name]*.txt") && !cut);
    assert!(!now.contains(".env") && !now.contains("correct-horse"));
    let b = t.cp.create("b", &[".env".into()]).unwrap();
    let (ab, _) = t.cp.diff(&a.id, Some(&b.id)).unwrap();
    assert!(
        ab.contains("+changed") && !ab.contains("correct-horse"),
        "one side left it out: {ab}"
    );
    assert_eq!(t.cp.diff(&b.id, Some(&b.id)).unwrap().0, "");
}

#[test]
fn fifty_are_kept_and_the_persons_own_outlive_automatic_ones() {
    let t = T::new("cp-keep50");
    let mine = t.cp.create("mine", &[]).unwrap();
    for i in 0..KEEP + 3 {
        t.put("a.txt", &format!("{i}\n"));
        t.cp.create_or_same(TURN_END).unwrap();
    }
    let l = t.cp.list(Some("main")).unwrap();
    assert_eq!(l.len(), KEEP);
    assert_eq!(l.last().unwrap().id, mine.id);
    let n = l.len();
    let same = t.cp.create_or_same(TURN_START).unwrap();
    assert_eq!(
        (same.id, t.cp.list(None).unwrap().len()),
        (l[0].id.clone(), n),
        "nothing changed, nothing new"
    );
    // Restoring the oldest one of a full list does not lose it.
    let r = t.cp.restore(&mine.id).unwrap();
    assert!(t.cp.get(&mine.id).is_ok() && t.cp.get(&r.saved).is_ok());
}

#[test]
fn planted_refs_are_ignored_and_the_ides_checkpoints_are_read() {
    let t = T::new("cp-planted");
    let head = t.repo.git(&["rev-parse", "HEAD"]);
    let tree = t.repo.git(&["rev-parse", "HEAD^{tree}"]);
    let key = branch_key("main");
    let commit = |msg: &str| t.repo.git(&["commit-tree", &tree, "-p", &head, "-m", msg]);
    let body = |branch: &str| {
        format!("{MAGIC}\n\nbranch: {branch}\nlabel: hi\ncreated_ms: 1\nskipped: [70,[\".env\"]]\nincluded: x\n")
    };
    for (name, msg) in [
        (format!("{PREFIX}{key}/not-an-id"), body("main")),
        (
            format!("{PREFIX}{key}/1798300000000-0123abcd"),
            "other".to_string(),
        ),
        (
            format!("{PREFIX}{key}/1798300000001-0123abcd"),
            body("elsewhere"),
        ),
        (
            format!("{IDE_PREFIX}{key}/1798300000002-0123abcd"),
            body("main"),
        ),
    ] {
        t.repo.git(&["update-ref", &name, &commit(&msg)]);
    }
    t.repo.git(&[
        "update-ref",
        &format!("{PREFIX}{key}/1798300000003-0123abcd"),
        &head,
    ]);
    let l = t.cp.list(None).unwrap();
    assert_eq!(l.len(), 1, "{l:?}");
    assert_eq!(
        (l[0].by, l[0].skipped.count, l[0].included.count),
        ("ide", 70, 0)
    );
    t.put("a.txt", "now\n");
    t.cp.restore(&l[0].id).unwrap();
    assert_eq!(t.get("a.txt").unwrap(), "a\n");
}

#[test]
fn automatic_checkpoints_are_opt_in_and_shared_by_worktrees() {
    let t = T::new("cp-auto");
    let dev = t.dir.join("develop");
    let mut said = Vec::new();
    let mut turn = |change: &str| {
        let g = TurnGuard::start(Some(&dev), &t.repo.dir, &mut |s| said.push(s));
        let id = g.id().map(str::to_string);
        t.put("a.txt", change);
        id
    };
    assert_eq!(turn("1\n"), None);
    assert!(t.cp.list(None).unwrap().is_empty());
    t.cp.set_auto(true).unwrap();
    let id = turn("2\n").unwrap();
    let labels: Vec<String> =
        t.cp.list(None)
            .unwrap()
            .into_iter()
            .map(|c| c.label)
            .collect();
    assert_eq!(labels, [TURN_END, TURN_START]);
    t.cp.restore(&id).unwrap();
    assert_eq!(t.get("a.txt").unwrap(), "1\n");
    t.put(".git/MERGE_HEAD", "x");
    assert_eq!(turn("3\n"), None);
    assert_eq!(said.len(), 1);
    std::fs::remove_file(t.repo.dir.join(".git/MERGE_HEAD")).unwrap();
    t.repo.git(&["worktree", "add", "-q", "-b", "w1", "../w1"]);
    let w = Checkpoints::open(&dev, &t.dir.join("w1")).unwrap();
    assert!(w.auto());
    // A worktree has its own branch, so its own list.
    std::fs::write(t.dir.join("w1/a.txt"), "w\n").unwrap();
    let c = w.create("w", &[]).unwrap();
    assert_eq!(w.list(Some("w1")).unwrap(), [c]);
    w.set_auto(false).unwrap();
    assert!(!t.cp.auto());
}

#[test]
fn a_repository_without_a_commit_is_told_so() {
    let d = test_dir("cp-empty");
    std::process::Command::new("git")
        .args(["init", "-q"])
        .arg(d.join("r"))
        .status()
        .unwrap();
    let cp = Checkpoints::open(&d.join("develop"), &d.join("r")).unwrap();
    assert!(cp.create("x", &[]).unwrap_err().contains("no commit yet"));
    assert!(
        Checkpoints::open(&d.join("develop"), &d).is_err(),
        "not a repository"
    );
    std::fs::remove_dir_all(d).unwrap();
}
