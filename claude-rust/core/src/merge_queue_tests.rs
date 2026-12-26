//! File: claude-rust/core/src/merge_queue_tests.rs
//!
//! Purpose: unit tests of crate::merge_queue with real temporary git repositories: sorting a group, conflicts, the
//! bounded search for the breaking offer, landing, and hostile offers (names, links, filters, hooks, endless checks).
//! Security: every control named in the module header has a planted case here (CWE-94, CWE-59, CWE-367, CWE-400,
//! CWE-639, CWE-862; NIST SP 800-53 SI-10, AC-6). All folders are private and temporary; nothing uses the network.
//! Dependencies: crate::git_run::testing, git, a POSIX shell for the check scripts (Unix only).
#![cfg(unix)]

use super::*;
use crate::develop::Actor;
use crate::fsutil::test_dir;
use crate::git_run::testing::TestRepo;
use std::io;

const A: &str = "th_00000000000000aa";
const B: &str = "th_00000000000000bb";

/// One repository attached to a project, with a check `sh check.sh` that lives in the repository.
struct Fix {
    dir: PathBuf,
    repo: TestRepo,
    store: DevelopStore,
    pj: String,
    check: String,
}

/// Fails when a file `bad*` exists. A file `slow` makes it wait.
const CHECK: &str = "[ -e slow ] && sleep 30\nfor f in bad*; do [ -e \"$f\" ] && { echo \"broken by $f\"; exit 1; }; done\nexit 0\n";

impl Fix {
    fn new(tag: &str) -> Fix {
        let dir = test_dir(tag);
        let repo = TestRepo::new(dir.join("repo dir"));
        repo.commit("check", &[("check.sh", CHECK)]);
        let store = DevelopStore::new(dir.join("data"));
        let act = |a: &str, p: Value| {
            store.act(Actor::Person, a, &p).unwrap().0["id"]
                .as_str()
                .unwrap()
                .to_string()
        };
        let pj = act(
            "projectCreate",
            json!({"name": "P", "workspaces": [repo.dir.to_string_lossy()]}),
        );
        let check = act(
            "checkAdd",
            json!({"projectId": pj, "name": "t", "argv": ["sh", "check.sh"], "timeoutSecs": 60}),
        );
        let f = Fix {
            dir,
            repo,
            store,
            pj,
            check,
        };
        f.approve(true);
        for t in [A, B] {
            CoordStore::new(f.store.dir().to_path_buf())
                .act(&crate::coord::Who::Person, "roleSet", &json!({"projectId": f.pj, "threadId": t, "role": if t == A { "coordinator" } else { "worker" }}))
                .unwrap();
        }
        f
    }

    fn approve(&self, yes: bool) {
        let id = self.check.clone();
        self.store
            .update(move |b, _| {
                let c = b.checks.iter_mut().find(|c| c.id == id).unwrap();
                c.approved_digest = yes.then(|| develop::check_digest(&c.argv, &c.workdir));
                Ok(())
            })
            .unwrap();
    }

    fn q(&self) -> Queues {
        Queues::new(self.store.dir())
    }

    fn open(&self) -> Repo {
        Repo::open(&self.repo.dir).unwrap()
    }

    fn try_offer(&self, thread: Option<&str>, rev: &str) -> R<Offer> {
        let n = NewOffer {
            project: &self.pj,
            thread,
            title: rev,
            rev,
            target: None,
        };
        self.q().offer(&self.store, &self.open(), &n)
    }

    fn offer(&self, thread: Option<&str>, rev: &str) -> String {
        self.try_offer(thread, rev).unwrap().id
    }

    fn try_run(&self, max_checks: usize) -> R<RunReport> {
        let o = RunOptions {
            target: None,
            check: Some(&self.check),
            max_checks,
            sandbox: Sandbox::Auto,
            allow_net: false,
        };
        self.q().run(&self.store, &self.open(), &o, &mut io::sink())
    }

    fn run(&self) -> RunReport {
        self.try_run(DEFAULT_CHECKS).unwrap()
    }

    fn get(&self, id: &str) -> Offer {
        let all = self.q().list(None).unwrap();
        all.iter()
            .flat_map(|q| &q.offers)
            .find(|o| o.id == id)
            .unwrap()
            .clone()
    }

    fn main(&self) -> String {
        self.repo.git(&["rev-parse", "refs/heads/main"])
    }
}

impl Drop for Fix {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

#[test]
fn halving_finds_the_breaker_with_few_checks() {
    for len in 1..=MAX_GROUP {
        for bad in 1..=len {
            let mut n = 0;
            let got = halve(len, "all".into(), |k| {
                n += 1;
                Ok(if k >= bad {
                    Checked::Fail(format!("{k}"))
                } else {
                    Checked::Pass
                })
            });
            let (pass, fail, _) = got.unwrap().unwrap();
            assert_eq!((pass, fail), (bad - 1, bad));
            assert!(n <= 5, "{n} checks for {len}");
        }
    }
    assert!(halve(4, String::new(), |_| Ok(Checked::Stop))
        .unwrap()
        .is_none());
}

/// The plan's own case: three offers, one conflicts, one breaks the check.
#[test]
fn three_offers_one_conflicts_one_breaks_and_the_good_one_lands() {
    let f = Fix::new("mq-three");
    f.repo.branch("good", &[("a.txt", "good\n")]);
    f.repo.branch("clash", &[("a.txt", "other\n")]);
    f.repo.branch("breaks", &[("bad.txt", "x\n")]);
    let (good, clash, breaks) = (
        f.offer(Some(A), "good"),
        f.offer(Some(B), "clash"),
        f.offer(None, "breaks"),
    );
    let base = f.main();
    let r = f.run();
    assert_eq!(r.ready, std::slice::from_ref(&good), "{r:?}");
    assert_eq!(r.returned.len(), 2);
    assert!(r.waiting.is_empty() && r.checks <= 5, "{r:?}");
    let c = f.get(&clash);
    assert_eq!(
        (c.state.as_str(), &c.files[..]),
        ("returned", &["a.txt".to_string()][..])
    );
    let b = f.get(&breaks);
    assert!(
        b.state == "returned"
            && b.tail.contains("broken by bad.txt")
            && b.tail.contains("exit code 1"),
        "{b:?}"
    );
    // Nothing in the person's repository moved before Land.
    assert_eq!(f.main(), base);
    assert_eq!(f.repo.git(&["status", "--porcelain"]), "");

    let e = f.q().land(&f.open(), None, Some(&base)).unwrap_err();
    assert!(
        e.contains("changed"),
        "another commit than the one shown: {e}"
    );
    let l = f.q().land(&f.open(), None, None).unwrap();
    assert_eq!(
        (l.from.as_str(), l.to.as_str()),
        (base.as_str(), f.main().as_str())
    );
    assert_eq!(
        fs::read_to_string(f.repo.dir.join("a.txt")).unwrap(),
        "good\n"
    );
    assert!(!f.repo.dir.join("bad.txt").exists());
    assert!(
        l.push
            .ends_with(&format!("push origin {}:refs/heads/main", l.to))
            && l.push.contains("repo dir'"),
        "{}",
        l.push
    );
    assert_eq!(f.get(&good).state, "landed");
    assert!(
        f.q().land(&f.open(), None, None).is_err(),
        "a second Land has nothing"
    );

    // The offering threads got messages without any text of the offer; the events name the steps.
    let c = CoordStore::new(f.store.dir().to_path_buf()).load().unwrap();
    let to = |t: &str| {
        c.messages
            .iter()
            .filter(|m| m.to == t)
            .map(|m| (m.trust.as_str(), m.text.as_str()))
            .collect::<Vec<_>>()
    };
    assert_eq!(to(A).len(), 2, "ready and landed");
    let b = to(B);
    assert!(
        b.len() == 1 && b[0].0 == "system" && b[0].1.contains(&clash) && !b[0].1.contains("a.txt"),
        "{b:?}"
    );
    let e = EventLog::new(f.store.dir())
        .read(None, &Default::default(), 500)
        .unwrap();
    let steps: Vec<&str> = e
        .events
        .iter()
        .filter(|e| e.store == "queue" && e.ids.contains(&good))
        .map(|e| e.action.as_str())
        .collect();
    assert_eq!(steps, ["offered", "ready", "landed"]);
}

#[test]
fn a_held_conflict_gets_another_try_when_its_rival_goes_back() {
    let f = Fix::new("mq-held");
    f.repo
        .branch("breaks", &[("a.txt", "breaks\n"), ("bad.txt", "x\n")]);
    f.repo.branch("later", &[("a.txt", "later\n")]);
    let (breaks, later) = (f.offer(None, "breaks"), f.offer(None, "later"));
    let r = f.run();
    assert_eq!((r.ready, r.returned), (vec![later], vec![breaks]));
}

#[test]
fn two_breakers_are_both_found_and_real_merges_land() {
    let f = Fix::new("mq-two");
    for i in 0..6 {
        let name = if i == 1 || i == 4 {
            format!("bad{i}")
        } else {
            format!("ok{i}")
        };
        f.repo.branch(&name, &[(name.as_str(), "x\n")]);
        f.offer(None, &name);
    }
    let r = f.run();
    assert_eq!((r.ready.len(), r.returned.len()), (4, 2), "{r:?}");
    f.q().land(&f.open(), Some("main"), None).unwrap();
    assert!(f.repo.dir.join("ok5").exists() && !f.repo.dir.join("bad4").exists());
    f.repo.git(&["fsck", "--strict"]);
    assert_eq!(
        f.repo.git(&["log", "-1", "--format=%an"]),
        "NEXUS merge queue"
    );
}

#[test]
fn the_check_limit_stops_the_search_and_blames_nobody() {
    let f = Fix::new("mq-limit");
    for n in ["ok1", "ok2", "bad3", "ok4"] {
        f.repo.branch(n, &[(n, "x\n")]);
        f.offer(None, n);
    }
    let r = f.try_run(2).unwrap();
    assert_eq!(
        (r.checks, r.ready.len(), r.returned.len(), r.waiting.len()),
        (2, 0, 0, 4),
        "{r:?}"
    );
    assert!(r.note.contains("Stopped after 2"));
}

#[test]
fn a_target_that_fails_itself_blames_no_offer() {
    let f = Fix::new("mq-base");
    f.repo.commit("break main", &[("bad-main", "x\n")]);
    f.repo.branch("ok", &[("ok", "x\n")]);
    let id = f.offer(None, "ok");
    let r = f.run();
    assert!(
        r.returned.is_empty() && r.waiting == [id] && r.tail.contains("bad-main"),
        "{r:?}"
    );
}

#[test]
fn a_ready_group_grows_and_is_dropped_when_the_target_moves() {
    let f = Fix::new("mq-grow");
    f.repo.branch("one", &[("one", "1\n")]);
    f.repo.branch("two", &[("two", "2\n")]);
    let one = f.offer(None, "one");
    f.run();
    let two = f.offer(None, "two");
    let r = f.run();
    assert_eq!((r.ready, r.checks), (vec![one.clone(), two.clone()], 1));
    f.repo.commit("main moves", &[("c.txt", "c\n")]);
    let e = f.q().land(&f.open(), None, None).unwrap_err();
    assert!(e.contains("moved"), "{e}");
    // The next run builds on the new target.
    let f2 = f.run();
    assert_eq!(f2.ready, [one.clone(), two.clone()]);
    // Withdrawing one member makes the rest wait for a new test.
    f.q().withdraw(&one, None).unwrap();
    assert_eq!(f.get(&two).state, "waiting");
    assert!(f.q().land(&f.open(), None, None).is_err());
    assert_eq!(f.run().ready, [two]);
    f.q().land(&f.open(), None, None).unwrap();
    assert!(!f.repo.dir.join("one").exists() && f.repo.dir.join("two").exists());
}

#[test]
fn land_never_touches_a_dirty_checkout_or_untracked_files() {
    let f = Fix::new("mq-dirty");
    f.repo
        .branch("new", &[("a.txt", "new\n"), ("n.txt", "new\n")]);
    f.offer(None, "new");
    f.run();
    let base = f.main();
    fs::write(f.repo.dir.join("a.txt"), "my work\n").unwrap();
    let e = f.q().land(&f.open(), None, None).unwrap_err();
    assert!(e.contains("uncommitted"), "{e}");
    assert_eq!(
        fs::read_to_string(f.repo.dir.join("a.txt")).unwrap(),
        "my work\n"
    );
    // Even a change in another file.
    fs::write(f.repo.dir.join("a.txt"), "a\n").unwrap();
    fs::write(f.repo.dir.join("b.txt"), "mine\n").unwrap();
    assert!(f.q().land(&f.open(), None, None).is_err());
    fs::write(f.repo.dir.join("b.txt"), "b\n").unwrap();
    // An untracked file that the merge would overwrite.
    fs::write(f.repo.dir.join("n.txt"), "untracked\n").unwrap();
    let e = f.q().land(&f.open(), None, None).unwrap_err();
    assert!(e.contains("untracked"), "{e}");
    assert_eq!(
        (
            f.main(),
            fs::read_to_string(f.repo.dir.join("n.txt")).unwrap()
        ),
        (base, "untracked\n".into())
    );
    fs::remove_file(f.repo.dir.join("n.txt")).unwrap();
    f.q().land(&f.open(), None, None).unwrap();
    assert_eq!(f.repo.git(&["status", "--porcelain"]), "");
}

#[test]
fn land_moves_a_target_that_is_not_checked_out_and_works_from_a_worktree() {
    let f = Fix::new("mq-wt");
    f.repo.branch("new", &[("n.txt", "new\n")]);
    f.repo.git(&["checkout", "-q", "-b", "elsewhere"]);
    let wt = f.dir.join("wt");
    f.repo.git(&[
        "worktree",
        "add",
        "-q",
        "--detach",
        &wt.to_string_lossy(),
        "new",
    ]);
    let r = Repo::open(&wt).unwrap();
    let n = NewOffer {
        project: &f.pj,
        thread: None,
        title: "t",
        rev: "HEAD",
        target: None,
    };
    f.q().offer(&f.store, &r, &n).unwrap();
    f.run();
    fs::write(f.repo.dir.join("a.txt"), "unrelated work\n").unwrap();
    let l = f.q().land(&r, None, None).unwrap();
    assert_eq!(f.main(), l.to);
    assert!(
        !f.repo.dir.join("n.txt").exists(),
        "the other branch's checkout stays as it was"
    );
}

#[test]
fn only_an_approved_check_runs_and_a_revoked_one_stops_the_run() {
    let f = Fix::new("mq-appr");
    f.repo.branch("ok", &[("ok", "x\n")]);
    let id = f.offer(None, "ok");
    f.approve(false);
    assert!(f.try_run(4).unwrap_err().contains("Approve"));
    assert_eq!(f.get(&id).state, "waiting");
    // Another project's check is unknown here.
    let o = RunOptions {
        target: None,
        check: Some("ck_0000000000000000"),
        max_checks: 1,
        sandbox: Sandbox::Auto,
        allow_net: false,
    };
    assert!(f.q().run(&f.store, &f.open(), &o, &mut io::sink()).is_err());
}

#[test]
fn a_second_runner_is_refused_and_a_crash_is_cleaned_up() {
    let f = Fix::new("mq-lock");
    f.repo.branch("ok", &[("ok", "x\n")]);
    let id = f.offer(None, "ok");
    let key = key_of(&f.open());
    let held = f.q().run_lock(&key, 1_000).unwrap();
    assert!(f.try_run(4).unwrap_err().contains("Another run"));
    assert!(f
        .q()
        .land(&f.open(), None, None)
        .unwrap_err()
        .contains("Another run"));
    // The state a killed runner leaves: "testing" and files in work/.
    f.q()
        .update(&key, |q, _| {
            q.offers[0].state = "testing".into();
            Ok(((), vec![]))
        })
        .unwrap();
    assert_eq!(f.get(&id).state, "testing");
    drop(held);
    // Another test may start a program right now; it holds a copy of the lock until it begins.
    let until = Instant::now() + Duration::from_secs(5);
    while f.get(&id).state != "waiting" {
        assert!(Instant::now() < until, "nobody tests it");
    }
    let work = f.q().folder(&key).join("work");
    fs::create_dir_all(&work).unwrap();
    fs::write(work.join("bad-left-over"), "x").unwrap();
    assert_eq!(f.run().ready, [id]);
    assert!(!work.exists());
}

#[test]
fn an_endless_check_is_stopped_with_its_children() {
    let f = Fix::new("mq-slow");
    let id = f.check.clone();
    f.store
        .update(move |b, _| {
            b.checks
                .iter_mut()
                .find(|c| c.id == id)
                .unwrap()
                .timeout_secs = 1;
            Ok(())
        })
        .unwrap();
    f.repo.branch("slow", &[("slow", "x\n")]);
    let id = f.offer(None, "slow");
    let t = Instant::now();
    let r = f.run();
    assert!(
        t.elapsed() < Duration::from_secs(20) && r.returned == [id.clone()],
        "{r:?}"
    );
    assert!(f.get(&id).tail.contains("time limit"));
}

/// Offers that try to start a program or to leave the test folder.
#[test]
fn hostile_offers_start_nothing_and_stay_inside() {
    let f = Fix::new("mq-evil");
    let mark = f.dir.join("ran");
    let evil = format!("#!/bin/sh\ntouch '{}'\n", mark.display());
    // A merge driver, filter and hooks folder that the offer's files ask for. The person's config defines none; the
    // files alone must do nothing.
    f.repo.branch(
        "attrs",
        &[
            (".gitattributes", "*.txt merge=evil filter=evil diff=evil\n"),
            ("evil.sh", &evil),
            ("hooks/post-checkout", &evil),
            (".githooks/post-merge", &evil),
        ],
    );
    let attrs = f.offer(None, "attrs");
    // A link that points outside and a file the check would write through it.
    f.repo.git(&["checkout", "-q", "-b", "link", "main"]);
    std::os::unix::fs::symlink("/etc", f.repo.dir.join("sub")).unwrap();
    f.repo.commit("link", &[]);
    f.repo.git(&["checkout", "-q", "main"]);
    let link = f.offer(None, "link");
    let r = f.run();
    assert_eq!(r.ready, [attrs, link.clone()], "{r:?}");
    assert!(!mark.exists(), "nothing of an offer ran outside the check");

    // With the check's work folder behind that link, the offer fails instead of running in /etc.
    let id = f.check.clone();
    f.store
        .update(move |b, _| {
            b.checks.iter_mut().find(|c| c.id == id).unwrap().workdir = "sub".into();
            Ok(())
        })
        .unwrap();
    f.approve(true);
    f.repo.commit("sub", &[]);
    let r = f.run();
    assert!(
        r.ready.is_empty() && r.tail.contains("work folder is missing"),
        "main has no sub: {r:?}"
    );
}

/// Trees made by hand: names that git itself would not let a person add.
#[test]
fn trees_with_git_names_or_control_characters_are_handled() {
    let f = Fix::new("mq-names");
    let blob = f.repo.git(&["hash-object", "-w", "check.sh"]);
    let plant = |name: &str| {
        let tree = |line: String| {
            let mut c = Command::new("git")
                .args(["mktree", "-z"])
                .current_dir(&f.repo.dir)
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                .spawn()
                .unwrap();
            c.stdin.take().unwrap().write_all(line.as_bytes()).unwrap();
            String::from_utf8(c.wait_with_output().unwrap().stdout)
                .unwrap()
                .trim()
                .to_string()
        };
        let inner = tree(format!("100644 blob {blob}\tconfig\0"));
        let t = tree(format!("040000 tree {inner}\t{name}\0"));
        f.repo.git(&["commit-tree", &t, "-p", "main", "-m", "x"])
    };
    for name in [".git", ".GIT", ".."] {
        let c = plant(name);
        let id = f.offer(None, &c);
        assert!(f.run().returned.contains(&id));
        assert!(
            f.get(&id).reason.contains(".git"),
            "{name}: {:?}",
            f.get(&id)
        );
    }
    // Two sides of one oddly named file: the stored conflict name has no control or direction characters.
    let odd = "x\u{1b}[31m\u{202e}y";
    f.repo.commit("odd", &[(odd, "0\n")]);
    f.repo.branch("odd1", &[(odd, "1\n")]);
    f.repo.branch("odd2", &[(odd, "2\n")]);
    f.offer(None, "odd1");
    let id = f.offer(None, "odd2");
    f.run();
    let o = f.get(&id);
    assert_eq!(o.files, ["x\u{fffd}[31m\u{fffd}y"], "{o:?}");
}

#[test]
fn lfs_like_filters_stop_a_checked_out_land_only() {
    let f = Fix::new("mq-lfs");
    f.repo.branch(
        "lfs",
        &[
            ("sub/.gitattributes", "*.bin filter=lfs\n"),
            ("sub/x.bin", "pointer\n"),
        ],
    );
    f.offer(None, "lfs");
    f.run();
    let e = f.q().land(&f.open(), None, None).unwrap_err();
    assert!(e.contains("filters"), "{e}");
    f.repo.git(&["checkout", "-q", "-b", "away"]);
    f.q().land(&f.open(), None, None).unwrap();
}

#[test]
fn offers_are_validated_and_bounded() {
    let f = Fix::new("mq-valid");
    f.repo.branch("ok", &[("ok", "x\n")]);
    for rev in ["--all", "nope", "ok^{tree}", "a b", ""] {
        assert!(f.try_offer(None, rev).is_err(), "{rev}");
    }
    assert!(f
        .try_offer(None, "main")
        .unwrap_err()
        .contains("already holds"));
    assert!(
        f.try_offer(Some("th_00000000000000cc"), "ok").is_err(),
        "a thread of no project"
    );
    let n = NewOffer {
        project: &f.pj,
        thread: None,
        title: "t",
        rev: "ok",
        target: Some("--upload-pack=x"),
    };
    assert!(f.q().offer(&f.store, &f.open(), &n).is_err());
    f.offer(Some(A), "ok");
    assert!(f
        .try_offer(Some(B), "ok")
        .unwrap_err()
        .contains("already in the queue"));
    // A thread's own limit.
    f.repo.git(&["checkout", "-q", "-b", "many", "main"]);
    for i in 1..MAX_OPEN_PER_THREAD {
        let c = f.repo.commit("many", &[("m", &i.to_string())]);
        f.offer(Some(A), &c);
    }
    let c = f.repo.commit("many", &[("m", "last")]);
    assert!(f.try_offer(Some(A), &c).unwrap_err().contains("Too many"));
    f.offer(Some(B), &c);
}

#[test]
fn a_model_uses_only_its_projects_repositories_and_its_own_offers() {
    let f = Fix::new("mq-model");
    f.repo.branch("ok", &[("ok", "x\n")]);
    f.repo.branch("two", &[("two", "x\n")]);
    let other = TestRepo::new(f.dir.join("private"));
    other.branch("ok", &[("ok", "x\n")]);
    let tool = |t: &str, v: Value| crate::merge_queue_cli::tool(&f.store, &f.pj, t, &v);
    let offered = tool(
        A,
        json!({"action": "offer", "commit": "ok", "title": "Mine"}),
    )
    .unwrap();
    let id = offered["offer"]["id"].as_str().unwrap().to_string();
    let away = tool(
        A,
        json!({"action": "offer", "commit": "ok", "title": "x", "folder": other.dir}),
    )
    .unwrap_err();
    let missing = tool(
        A,
        json!({"action": "offer", "commit": "ok", "title": "x", "folder": "/no/such"}),
    )
    .unwrap_err();
    assert_eq!(
        away, missing,
        "the answer does not tell which folders exist"
    );
    // Another thread sees nothing of it and cannot take it back.
    let seen = tool(B, json!({"action": "list"})).unwrap();
    assert_eq!(seen["queues"][0]["offers"], json!([]));
    assert!(seen["queues"][0].get("root").is_none());
    assert_eq!(
        tool(B, json!({"action": "withdraw", "offerId": id})).unwrap_err(),
        tool(
            B,
            json!({"action": "withdraw", "offerId": "of_0000000000000000"})
        )
        .unwrap_err()
    );
    for a in ["run", "land", "approve"] {
        assert!(tool(A, json!({"action": a}))
            .unwrap_err()
            .contains("person"));
    }
    assert_eq!(
        tool(A, json!({"action": "withdraw", "offerId": id})).unwrap()["offer"]["state"],
        "withdrawn"
    );
    assert!(tool(A, json!({"action": "withdraw", "offerId": id})).is_err());
}

#[test]
fn a_damaged_or_edited_queue_file_is_refused() {
    let f = Fix::new("mq-file");
    f.repo.branch("ok", &[("ok", "x\n")]);
    f.offer(None, "ok");
    let p = f.q().folder(&key_of(&f.open())).join("queue.json");
    let good = fs::read_to_string(&p).unwrap();
    for bad in [
        good.replace("\"waiting\"", "\"done\""),
        good.replace("\"target\": \"main\"", "\"target\": \"--x\""),
        "{".into(),
    ] {
        fs::write(&p, bad).unwrap();
        assert!(f.q().list(None).unwrap_err().contains("damaged"));
        assert!(f.try_offer(None, "ok").is_err());
    }
}

#[test]
fn the_push_command_uses_only_plain_remote_names() {
    let f = Fix::new("mq-push");
    let r = f.open();
    let fut = Future {
        target: "main".into(),
        tip: "a".repeat(40),
        ..Default::default()
    };
    assert!(push_command(&r, &r.git(), &fut).contains(" push origin "));
    f.repo.git(&["config", "branch.main.remote", "up-stream"]);
    assert!(push_command(&r, &r.git(), &fut).contains(" push up-stream "));
    f.repo.git(&["config", "branch.main.remote", "x;touch y"]);
    assert!(push_command(&r, &r.git(), &fut).contains(" push origin "));
}
