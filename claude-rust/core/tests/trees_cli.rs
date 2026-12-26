//! File: claude-rust/core/tests/trees_cli.rs
//!
//! Purpose: the commands that work on whole checkouts, end to end with the real programs, real git repositories and a
//! small OpenAI-compatible server in this test: `nexus checkpoint` and checkpoints around agent turns (SHP-2), agent
//! worktrees (SHP-3), overlap reports (SHP-4), and going back in a session or forking it (SHP-9).
//! Security: several processes lose no checkpoint (CWE-362), nothing is restored without a typed word or `--yes`
//! (CWE-862), files that look like secrets are left out (CWE-538), hostile ids and folders are refused (CWE-20, CWE-22).
//! Everything lives in a private folder under the system temp folder and is removed at the end.
//! Dependencies: the built `nexus` and `nexus-develop` binaries, git, serde_json.

use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};

/// A data folder and a repository with one commit, removed at the end.
struct Fix {
    root: PathBuf,
    data: PathBuf,
    repo: PathBuf,
}

impl Fix {
    fn new(tag: &str) -> Fix {
        let root = std::env::temp_dir().join(format!("nexus-trees-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let (data, repo) = (root.join("data"), root.join("repo"));
        std::fs::create_dir_all(&data).unwrap();
        std::fs::create_dir_all(&repo).unwrap();
        let f = Fix { root, data, repo };
        f.git(&["init", "-q", "-b", "main"]);
        f.write("a.txt", "one\n");
        f.git(&["add", "-A"]);
        f.git(&["commit", "-q", "-m", "first"]);
        f
    }
    fn write(&self, rel: &str, text: &str) {
        let p = self.repo.join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, text).unwrap();
    }
    fn read(&self, rel: &str) -> String {
        std::fs::read_to_string(self.repo.join(rel)).unwrap_or_default()
    }
    fn git(&self, args: &[&str]) -> String {
        let o = Command::new("git")
            .args(["-c", "user.name=T", "-c", "user.email=t@example.invalid"])
            .args(["-c", "core.autocrlf=false"])
            .args(args)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .current_dir(&self.repo)
            .output()
            .unwrap();
        let err = String::from_utf8_lossy(&o.stderr);
        assert!(o.status.success(), "{args:?}: {err}");
        String::from_utf8_lossy(&o.stdout).trim().to_string()
    }
    /// A NEXUS program started in the repository, without a terminal.
    fn spawn(&self, exe: &str, args: &[&str]) -> Child {
        Command::new(exe)
            .args(args)
            .arg(format!("--nexus-data-dir={}", self.data.display()))
            .current_dir(&self.repo)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap()
    }
    fn nexus(&self, args: &[&str]) -> (Option<i32>, String, String) {
        finish(self.spawn(NEXUS, args))
    }
    /// A command that must work; returns what it printed.
    fn ok(&self, args: &[&str]) -> String {
        let (c, out, err) = self.nexus(args);
        assert_eq!(c, Some(0), "{args:?}: {out}{err}");
        out
    }
    fn json(&self, args: &[&str]) -> Value {
        serde_json::from_str(&self.ok(args)).unwrap()
    }
    /// An agent run in auto-edit mode against `url`.
    fn run_agent(&self, url: &str, more: &[&str], task: &str) -> (Option<i32>, String, String) {
        let base = ["--endpoint", url, "--model", "m", "--mode", "auto-edit"];
        self.nexus(&[&base[..], &["--max-steps", "4"], more, &[task]].concat())
    }
}

impl Drop for Fix {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

const NEXUS: &str = env!("CARGO_BIN_EXE_nexus");
const DEVELOP: &str = env!("CARGO_BIN_EXE_nexus-develop");

fn finish(c: Child) -> (Option<i32>, String, String) {
    let o = c.wait_with_output().unwrap();
    (
        o.status.code(),
        String::from_utf8_lossy(&o.stdout).into_owned(),
        String::from_utf8_lossy(&o.stderr).into_owned(),
    )
}

/// A fake model: request number `n` (from 0) gets `answers[n]`, later ones the last. Returns its URL.
fn model(answers: &'static [&'static str]) -> String {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", l.local_addr().unwrap());
    std::thread::spawn(move || {
        for (n, c) in l.incoming().enumerate() {
            let mut c = c.unwrap();
            let mut r = BufReader::new(c.try_clone().unwrap());
            let (mut line, mut len) = (String::new(), 0usize);
            while r.read_line(&mut line).unwrap_or(0) > 0 && line != "\r\n" {
                if let Some(v) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                    len = v.trim().parse().unwrap();
                }
                line.clear();
            }
            let mut body = vec![0; len];
            r.read_exact(&mut body).unwrap();
            let say = answers[n.min(answers.len() - 1)];
            let out = json!({ "choices": [{ "message": { "content": say } }] }).to_string();
            let _ = write!(
                c,
                "HTTP/1.1 200 X\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{out}",
                out.len()
            );
        }
    });
    url
}

const WRITE: &str = "FILE: a.txt\n```\ntwo\n```\nLIST: .";
const DONE: &str = "DONE: changed a.txt";

#[test]
fn checkpoints_by_hand_and_around_an_agent_turn() {
    let f = Fix::new("hand");
    f.write("new/b.txt", "b\n");
    f.write(".env", "A=1\n");
    let said = f.ok(&["checkpoint", "take", "before the change"]);
    assert!(said.contains("left out") && said.contains(".env"), "{said}");
    let id = f.json(&["checkpoint", "list", "--json"])["checkpoints"][0]["id"]
        .as_str()
        .unwrap()
        .to_string();
    f.write("a.txt", "changed\n");
    let diff = f.ok(&["checkpoint", "diff", &id]);
    assert!(diff.contains("+changed") && !diff.contains("A=1"), "{diff}");

    // Nobody typed the word: nothing changes.
    let (c, _, err) = f.nexus(&["checkpoint", "restore", &id]);
    assert_eq!(
        (c, f.read("a.txt").as_str()),
        (Some(1), "changed\n"),
        "{err}"
    );
    f.ok(&["checkpoint", "restore", &id, "--yes"]);
    assert_eq!(
        (f.read("a.txt"), f.read(".env")),
        ("one\n".into(), "A=1\n".into())
    );

    // Hostile and wrong input.
    for bad in [
        &["checkpoint", "restore", "../../HEAD", "--yes"][..],
        &["checkpoint", "restore", "--force", "--yes"],
        &["checkpoint", "take", "--include", "../outside"],
        &["checkpoint", "list", "--folder", "/nowhere/at/all"],
        &["checkpoint", "auto", "maybe"],
        &["checkpoint", "burn"],
        &["checkpoint"],
    ] {
        if bad[1..].contains(&"take") {
            // A name that is not one of the files left out is not saved, whatever it is.
            assert!(!f.ok(bad).contains("included"));
            continue;
        }
        let (c, _, err) = f.nexus(bad);
        assert!(matches!(c, Some(1 | 2)), "{bad:?}: {c:?} {err}");
    }

    // Around a turn: only after the person switched it on.
    let url = model(&[WRITE, DONE]);
    let count = || {
        f.json(&["checkpoint", "list", "--json"])["checkpoints"]
            .as_array()
            .unwrap()
            .len()
    };
    let before = count();
    let (c, _, err) = f.run_agent(&url, &[], "change a.txt");
    assert_eq!((c, f.read("a.txt").as_str()), (Some(0), "two\n"), "{err}");
    assert_eq!(count(), before);
    f.write("a.txt", "three\n");
    f.ok(&["checkpoint", "auto", "on"]);
    let url = model(&[WRITE, DONE]);
    f.run_agent(&url, &[], "change a.txt again");
    let l = f.json(&["checkpoint", "list", "--json"]);
    let label = |i: usize| l["checkpoints"][i]["label"].as_str().unwrap().to_string();
    assert_eq!(
        (label(0), label(1)),
        ("agent turn end".into(), "agent turn start".into()),
        "{l}"
    );
    f.ok(&[
        "checkpoint",
        "restore",
        l["checkpoints"][1]["id"].as_str().unwrap(),
        "--yes",
    ]);
    assert_eq!(f.read("a.txt"), "three\n");
}

#[test]
fn processes_that_take_checkpoints_at_once_lose_none() {
    let f = Fix::new("race");
    f.write("a.txt", "changed\n");
    let all: Vec<Child> = (0..8)
        .map(|i| f.spawn(NEXUS, &["checkpoint", "take", &format!("n{i}")]))
        .collect();
    for c in all {
        let (code, _, err) = finish(c);
        assert_eq!(code, Some(0), "{err}");
    }
    let l = f.json(&["checkpoint", "list", "--json"]);
    let mut labels: Vec<&str> = l["checkpoints"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["label"].as_str().unwrap())
        .collect();
    labels.sort_unstable();
    assert_eq!(labels, ["n0", "n1", "n2", "n3", "n4", "n5", "n6", "n7"]);
    assert_eq!(
        f.git(&["status", "--porcelain"]),
        "M a.txt",
        "the person's index is untouched"
    );
}

const THREAD: &str = "th_00000000000000aa";

#[test]
fn an_agent_works_in_its_own_checkout_and_finishing_needs_a_yes() {
    let f = Fix::new("worktree");
    let said = f.ok(&["worktree", "new", "builder", "--thread", THREAD]);
    let w = f.json(&["worktree", "list", "--json"])["worktrees"][0].clone();
    let (id, folder) = (
        w["id"].as_str().unwrap(),
        PathBuf::from(w["folder"].as_str().unwrap()),
    );
    assert!(
        said.contains(id) && w["branch"] == "agent/builder",
        "{said} {w}"
    );

    // The run changes the file there, by worktree id or by the thread that owns it, and leaves the checkout alone.
    let url = model(&[WRITE, DONE]);
    let (c, _, err) = f.run_agent(&url, &["--worktree", id], "change a.txt");
    assert_eq!(c, Some(0), "{err}");
    let there = std::fs::read_to_string(folder.join("a.txt")).unwrap();
    assert_eq!(
        (there.as_str(), f.read("a.txt").as_str()),
        ("two\n", "one\n")
    );
    let (c, _, err) = f.run_agent(&url, &["--worktree", "th_00000000000000bb"], "change a.txt");
    assert!(c == Some(2) && err.contains("owns no worktree"), "{err}");

    let rep = f.json(&["worktree", "finish", id, "--json"]);
    assert_eq!(rep["uncommitted"]["names"], json!(["a.txt"]));
    let token = rep["token"].as_str().unwrap();
    // No word, no token, an old token, an agent's command: nothing is removed.
    for args in [
        &["worktree", "remove", id][..],
        &["worktree", "remove", id, "--yes"],
        &["worktree", "remove", id, "--yes", "--token", "0"],
        &[
            "worktree",
            "remove",
            "../../repo",
            "--yes",
            "--token",
            token,
        ],
    ] {
        assert_eq!(f.nexus(args).0, Some(1), "{args:?}");
    }
    let o = Command::new(NEXUS)
        .args(["worktree", "remove", id, "--yes", "--token", token])
        .arg(format!("--nexus-data-dir={}", f.data.display()))
        .env("NEXUS_AGENT_RUN", "1")
        .current_dir(&f.repo)
        .output()
        .unwrap();
    assert!(!o.status.success() && folder.join("a.txt").is_file());
    f.ok(&["worktree", "remove", id, "--yes", "--token", token]);
    assert!(!folder.exists());
    assert_eq!(
        f.git(&["branch", "--list", "agent/*"]),
        "agent/builder",
        "the branch stays"
    );
}

#[test]
fn processes_that_make_worktrees_at_once_keep_the_rules() {
    let f = Fix::new("worktree-race");
    // One thread asks six times under different names: it gets one.
    let all: Vec<Child> = (0..6)
        .map(|i| {
            f.spawn(
                NEXUS,
                &["worktree", "new", &format!("n{i}"), "--thread", THREAD],
            )
        })
        .collect();
    let won = all
        .into_iter()
        .map(|c| finish(c).0)
        .filter(|c| *c == Some(0))
        .count();
    // The same name six times without an owner: git lets one have the branch, and nothing of the others stays.
    let all: Vec<Child> = (0..6)
        .map(|_| f.spawn(NEXUS, &["worktree", "new", "same"]))
        .collect();
    let same = all
        .into_iter()
        .map(|c| finish(c).0)
        .filter(|c| *c == Some(0))
        .count();
    let l = f.json(&["worktree", "list", "--json"]);
    assert_eq!(
        (won, same, l["worktrees"].as_array().unwrap().len()),
        (1, 1, 2),
        "{l}"
    );
    assert_eq!(f.git(&["worktree", "list"]).lines().count(), 3);
    for w in l["worktrees"].as_array().unwrap() {
        assert_eq!(w["state"], "ready", "{w}");
    }
}

#[test]
fn overlap_reports_show_agents_in_other_checkouts_and_lose_no_plan() {
    let f = Fix::new("overlap");
    let develop = |args: &[&str]| {
        let (c, out, err) = finish(f.spawn(DEVELOP, args));
        assert_eq!(c, Some(0), "{args:?}: {out}{err}");
        out
    };
    // Eight processes announce at once for the same person.
    let all: Vec<Child> = (0..8)
        .map(|i| {
            f.spawn(
                DEVELOP,
                &[
                    "overlap",
                    "announce",
                    &format!("src/f{i}.rs"),
                    "--symbol",
                    "Parser::next",
                ],
            )
        })
        .collect();
    for c in all {
        let (code, _, err) = finish(c);
        assert_eq!(code, Some(0), "{err}");
    }
    let r: Value = serde_json::from_str(&develop(&["overlap", "report", "--json"])).unwrap();
    assert_eq!(
        r["announcers"][0]["plans"].as_array().unwrap().len(),
        8,
        "{r}"
    );

    // A run in another worktree announces what it changes by itself; the staged check here names it.
    f.ok(&["worktree", "new", "builder"]);
    let id = f.json(&["worktree", "list", "--json"])["worktrees"][0]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let url = model(&[WRITE, DONE]);
    let (c, _, err) = f.run_agent(&url, &["--worktree", &id], "change a.txt");
    assert_eq!(c, Some(0), "{err}");
    f.write("a.txt", "mine\n");
    f.git(&["add", "a.txt"]);
    let said = develop(&["overlap", "staged"]);
    assert!(
        said.contains("a.txt is staged: a nexus run plans a.txt"),
        "{said}"
    );
    assert!(develop(&["overlap", "announce", "a.txt"]).contains("a nexus run"));
    f.git(&["commit", "-q", "-m", "a hint stops nothing"]);

    develop(&["overlap", "withdraw"]);
    let r: Value = serde_json::from_str(&develop(&["overlap", "report", "--json"])).unwrap();
    assert_eq!(r["announcers"].as_array().unwrap().len(), 1);
    develop(&[
        "overlap",
        "clear",
        r["announcers"][0]["key"].as_str().unwrap(),
    ]);
    assert!(develop(&["overlap", "report"]).contains("no plans meet"));
    for bad in [
        &["overlap", "announce", "../x"][..],
        &["overlap", "clear", "../../x"],
        &["overlap", "announce"],
        &["overlap"],
    ] {
        assert_ne!(finish(f.spawn(DEVELOP, bad)).0, Some(0), "{bad:?}");
    }
}

#[test]
fn a_stopped_session_goes_back_with_its_files_and_forks_into_a_worktree() {
    let f = Fix::new("rewind");
    f.ok(&["checkpoint", "auto", "on"]);
    let url = model(&[WRITE, DONE]);
    let (c, out, err) = f.run_agent(&url, &[], "change a.txt");
    assert_eq!(c, Some(0), "{err}");
    let run: Value = serde_json::from_str(out.lines().last().unwrap()).unwrap();
    let id = run["session"].as_str().unwrap();
    // A second turn; the model says DONE.
    let (c, _, err) = f.nexus(&["--resume", id, "and now more"]);
    assert_eq!(c, Some(0), "{err}");
    let l = f.json(&["sessions", "prompts", id, "--json"]);
    let said: Vec<_> = l["prompts"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| (p["text"].clone(), p["checkpoint"] != ""))
        .collect();
    assert_eq!(
        said,
        [(json!("and now more"), true), (json!("change a.txt"), true)]
    );

    // The draft, then the fork with the text that the person read. Only DONE and names are in it.
    let draft = f.ok(&["sessions", "fork", id]);
    assert!(
        draft.contains("change a.txt")
            && draft.contains("--- Tool step (not run again): FILE: a.txt"),
        "{draft}"
    );
    let file = f.root.join("excerpt.txt");
    std::fs::write(&file, &draft).unwrap();
    let file = file.to_str().unwrap();
    assert_eq!(
        f.nexus(&["sessions", "fork", id, "--agent", "idea"]).0,
        Some(2),
        "no fork without a reviewed excerpt"
    );
    assert!(f
        .ok(&["sessions", "fork", id, "--agent", "idea", "--excerpt", file])
        .contains("agent/idea"));
    let w = f.json(&["worktree", "list", "--json"])["worktrees"][0].clone();
    let there = PathBuf::from(w["folder"].as_str().unwrap());
    assert_eq!(
        std::fs::read_to_string(there.join("a.txt")).unwrap(),
        "one\n",
        "no tool step ran again"
    );

    // Files need the typed words or --yes, and never an agent.
    assert_eq!(f.nexus(&["sessions", "rewind", id, "--files"]).0, Some(1));
    for args in [
        &["sessions", "rewind", id][..],
        &["sessions", "rewind", id, "--files", "--yes"],
        &["sessions", "rewind", id, "--undo"],
    ] {
        let o = Command::new(NEXUS)
            .args(args)
            .arg(format!("--nexus-data-dir={}", f.data.display()))
            .env("NEXUS_AGENT_RUN", "1")
            .current_dir(&f.repo)
            .output()
            .unwrap();
        assert_eq!(o.status.code(), Some(1), "{args:?}");
    }
    assert_eq!(f.read("a.txt"), "two\n");
    let said = f.ok(&[
        "sessions", "rewind", id, "--before", "1", "--files", "--yes",
    ]);
    assert!(
        said.contains("change a.txt") && f.read("a.txt") == "one\n",
        "{said}"
    );
    // It has no task now, so it needs one.
    assert_eq!(f.nexus(&["--resume", id]).0, Some(2));
    f.ok(&["sessions", "rewind", id, "--undo"]);
    assert_eq!(f.read("a.txt"), "one\n", "undo leaves files alone");
    assert_eq!(
        f.json(&["sessions", "prompts", id, "--json"])["prompts"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    for args in [
        &["sessions", "rewind", "../../x"][..],
        &["sessions", "prompts", "0000000000000000"],
        &["sessions", "rewind", id, "--before", "9"],
    ] {
        assert_eq!(f.nexus(args).0, Some(1), "{args:?}");
    }
}

#[test]
fn rewinds_at_once_take_back_one_prompt_each() {
    let f = Fix::new("rewind-race");
    let url = model(&[
        "DONE: 1", "DONE: 2", "DONE: 3", "DONE: 4", "DONE: 5", "DONE: 6",
    ]);
    let (c, out, err) = f.run_agent(&url, &[], "p1");
    assert_eq!(c, Some(0), "{err}");
    let run: Value = serde_json::from_str(out.lines().last().unwrap()).unwrap();
    let id = run["session"].as_str().unwrap();
    for i in 2..=6 {
        assert_eq!(f.nexus(&["--resume", id, &format!("p{i}")]).0, Some(0));
    }
    let all: Vec<Child> = (0..4)
        .map(|_| f.spawn(NEXUS, &["sessions", "rewind", id]))
        .collect();
    let mut done = 0;
    for c in all {
        let (code, _, err) = finish(c);
        // One that waited too long for the lock says so and changes nothing.
        assert!(code == Some(0) || err.contains("in use"), "{err}");
        done += usize::from(code == Some(0));
    }
    let l = f.json(&["sessions", "prompts", id, "--json"])["prompts"].clone();
    assert!(
        done > 0 && l.as_array().unwrap().len() == 6 - done,
        "{done} {l}"
    );
}
