//! File: claude-rust/core/tests/mind_cli.rs
//!
//! Purpose: what NEXUS remembers about work, end to end with the real programs and a small OpenAI-compatible server in
//! this test: `nexus memory` and the notes in an agent run (SHP-5), `nexus notes` (SHP-6), `nexus traces` (SHP-16).
//! Security: several processes lose no note (CWE-362); an agent's command cannot save or accept one (NIST AC-6);
//! secrets, hostile names and unknown options are refused (CWE-312, CWE-22, CWE-20). Everything lives in a private
//! folder under the system temp folder and is removed at the end.
//! Dependencies: the built `nexus` and `nexus-develop` binaries, git, serde_json.

use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{channel, Receiver};

const NEXUS: &str = env!("CARGO_BIN_EXE_nexus");

/// A data folder and a repository with one commit, removed at the end.
struct Fix {
    root: PathBuf,
    data: PathBuf,
    repo: PathBuf,
}

impl Fix {
    fn new(tag: &str) -> Fix {
        let root = std::env::temp_dir().join(format!("nexus-mind-{tag}-{}", std::process::id()));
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
        std::fs::write(self.repo.join(rel), text).unwrap();
    }
    fn git(&self, args: &[&str]) {
        let o = Command::new("git")
            .args(["-c", "user.name=T", "-c", "user.email=t@example.invalid"])
            .args(["-c", "core.autocrlf=false"])
            .args(args)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .current_dir(&self.repo)
            .output()
            .unwrap();
        assert!(o.status.success(), "{args:?}");
    }
    fn command(&self, args: &[&str]) -> Command {
        let mut c = Command::new(NEXUS);
        c.args(args)
            .arg(format!("--nexus-data-dir={}", self.data.display()))
            .current_dir(&self.repo)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        c
    }
    fn nexus(&self, args: &[&str]) -> (Option<i32>, String, String) {
        finish(self.command(args).spawn().unwrap())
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
}

impl Drop for Fix {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn finish(c: Child) -> (Option<i32>, String, String) {
    let o = c.wait_with_output().unwrap();
    (
        o.status.code(),
        String::from_utf8_lossy(&o.stdout).into_owned(),
        String::from_utf8_lossy(&o.stderr).into_owned(),
    )
}

/// A fake model that gives `answers` in order (then the last again) and hands every request body to the test.
fn model(answers: &'static [&'static str]) -> (String, Receiver<String>) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", l.local_addr().unwrap());
    let (tx, rx) = channel();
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
            let _ = tx.send(String::from_utf8_lossy(&body).into_owned());
            let say = answers[n.min(answers.len() - 1)];
            let out = json!({ "choices": [{ "message": { "content": say } }] }).to_string();
            let _ = write!(
                c,
                "HTTP/1.1 200 X\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{out}",
                out.len()
            );
        }
    });
    (url, rx)
}

#[test]
fn notes_are_the_persons_and_an_agent_run_gets_them_only_when_switched_on() {
    let f = Fix::new("notes");
    f.write("note.txt", "Use small commits.\n");
    f.write("secret.txt", "password: hunter2xK9q7\n");
    f.ok(&["memory", "save", "MEMORY.md", "note.txt"]);
    for bad in [
        &["memory", "save", "MEMORY.md", "note.txt"][..],
        &["memory", "save", "../x.md", "note.txt"],
        &["memory", "save", "x.md", "secret.txt"],
        &["memory", "save", "x.md", "none.txt"],
        &["memory", "delete", "MEMORY.md"],
        &["memory", "accept", "0123"],
    ] {
        let (c, _, err) = f.nexus(bad);
        assert_eq!(c, Some(1), "{bad:?}: {err}");
        assert!(!err.contains("hunter2"), "{err}");
    }
    for bad in [
        &["memory"][..],
        &["memory", "burn"],
        &["memory", "use", "maybe"],
        &["memory", "use", "on", "--index-chars", "99999999"],
        &["memory", "list", "--force"],
    ] {
        assert_eq!(f.nexus(bad).0, Some(2), "{bad:?}");
    }
    // SECURITY: what an agent's command may not do.
    for no in [
        &["memory", "use", "on"][..],
        &["memory", "save", "b.md", "note.txt"],
        &["memory", "delete", "MEMORY.md", "--yes"],
    ] {
        let mut c = f.command(no);
        c.env(claude_rust_core::rail::AGENT_ENV, "1");
        let (code, _, err) = finish(c.spawn().unwrap());
        assert!(
            code == Some(1) && err.contains("only the person"),
            "{no:?}: {err}"
        );
    }

    let (url, asked) = model(&[
        "NOTE: build-steps.md\n```\nRun make first.\n```\nDONE: looked",
        "DONE: again",
    ]);
    let run = [
        "--endpoint",
        url.as_str(),
        "--model",
        "m",
        "--max-steps",
        "2",
        "commits please",
    ];
    f.ok(&run);
    let body = asked.recv().unwrap();
    assert!(!body.contains("Use small commits."), "off by default");
    assert_eq!(f.json(&["memory", "proposals", "--json"]), json!([]));

    f.ok(&["memory", "use", "on"]);
    let (url, asked) = model(&["NOTE: build-steps.md\n```\nRun make first.\n```\nDONE: looked"]);
    let run = [
        "--endpoint",
        url.as_str(),
        "--model",
        "m",
        "--max-steps",
        "2",
        "commits please",
    ];
    f.ok(&run);
    assert!(asked.recv().unwrap().contains("Use small commits."));
    let list = f.json(&["memory", "list", "--json"]);
    assert_eq!(
        (
            list["notes"].as_array().unwrap().len(),
            list["proposals"].clone()
        ),
        (1, json!(1))
    );
    let id = f.json(&["memory", "proposals", "--json"])[0]["id"]
        .as_str()
        .unwrap()
        .to_string();
    f.ok(&["memory", "accept", &id]);
    assert!(f
        .ok(&["memory", "show", "build-steps.md"])
        .contains("Run make first."));
    assert!(f
        .ok(&["memory", "search", "make"])
        .contains("build-steps.md"));
    f.ok(&["memory", "delete", "build-steps.md", "--yes"]);
    assert!(f.ok(&["memory", "search", "make"]).contains("No note"));
}

#[test]
fn programs_that_save_notes_at_once_lose_none() {
    let f = Fix::new("race");
    f.write("note.txt", "text\n");
    let names: Vec<String> = (0..8).map(|i| format!("n{i}.md")).collect();
    let all: Vec<Child> = names
        .iter()
        .map(|n| {
            f.command(&["memory", "save", n, "note.txt"])
                .spawn()
                .unwrap()
        })
        .collect();
    for c in all {
        let (code, out, err) = finish(c);
        assert_eq!(code, Some(0), "{out}{err}");
    }
    let list = f.json(&["memory", "list", "--json"]);
    assert_eq!(list["notes"].as_array().unwrap().len(), 8);
    // Of eight that write the same new note, one wins; the others are told.
    let all: Vec<Child> = (0..8)
        .map(|_| {
            f.command(&["memory", "save", "same.md", "note.txt"])
                .spawn()
                .unwrap()
        })
        .collect();
    let won = all
        .into_iter()
        .map(finish)
        .filter(|r| r.0 == Some(0))
        .count();
    assert_eq!(won, 1);
}

#[test]
fn review_notes_become_one_prompt_that_a_run_can_read() {
    let f = Fix::new("review");
    f.write("a.txt", "one\ntwo changed\n");
    f.ok(&["notes", "add", "a.txt:2", "Say", "why."]);
    f.ok(&["notes", "add", "a.txt:1", "Keep this.", "--old"]);
    f.write(".env", "KEY=1\n");
    for bad in [
        &["notes", "add", "../a.txt:1", "x"][..],
        &["notes", "add", "a.txt:99", "x"],
        &["notes", "add", ".env:1", "x"],
        &["notes", "add", "a.txt:9", "x", "--old"],
        &["notes", "remove", "9"],
        &["notes", "list", "--thread", "../x"],
    ] {
        assert_eq!(f.nexus(bad).0, Some(1), "{bad:?}");
    }
    for bad in [
        &["notes"][..],
        &["notes", "add", "a.txt"],
        &["notes", "burn"],
        &["notes", "remove", "x"],
    ] {
        assert_eq!(f.nexus(bad).0, Some(2), "{bad:?}");
    }
    let mut c = f.command(&["notes", "add", "a.txt", "from an agent"]);
    c.env(claude_rust_core::rail::AGENT_ENV, "1");
    assert_eq!(finish(c.spawn().unwrap()).0, Some(1));

    let same = f.ok(&["notes", "prompt", "--keep"]);
    let text = f.ok(&["notes", "prompt"]);
    assert_eq!(same, text);
    assert!(
        text.contains("1. a.txt:2\n") && text.contains("two changed") && text.contains("Say why."),
        "{text}"
    );
    assert!(text.contains("2. a.txt:1 (a removed line"), "{text}");
    f.ok(&["notes", "edit", "1", "Say why, please."]);
    let text = f.ok(&["notes", "prompt"]);
    assert!(
        text.contains("Say why, please.") && !text.contains("Keep this."),
        "{text}"
    );

    // The prompt goes into a run through standard input.
    let (url, asked) = model(&["DONE: x"]);
    let mut run = f.command(&[
        "--endpoint",
        url.as_str(),
        "--model",
        "m",
        "--max-steps",
        "1",
        "-",
    ]);
    let mut c = run.stdin(Stdio::piped()).spawn().unwrap();
    c.stdin.take().unwrap().write_all(text.as_bytes()).unwrap();
    assert_eq!(finish(c).0, Some(0));
    assert!(asked.recv().unwrap().contains("Say why, please."));
    f.ok(&["notes", "clear"]);
    assert_eq!(f.json(&["notes", "list", "--json"])["notes"], json!([]));
}

/// SHP-16: sessions of nexus and, after the switch, of Claude Code are found again; nothing secret is stored, an
/// agent's command is refused, and the person can delete all of it.
#[test]
fn sessions_are_found_again_without_their_secrets() {
    let f = Fix::new("traces");
    let (home, secret) = (f.root.join("home"), format!("ghp_{}", "a1B2".repeat(9)));
    let project = home.join(".claude").join("projects").join("p");
    std::fs::create_dir_all(&project).unwrap();
    let edited = std::fs::canonicalize(&f.repo).unwrap().join("a.txt");
    let lines = [
        json!({"type": "user", "cwd": f.repo.to_string_lossy(), "timestamp": "2026-12-25T10:00:00Z", "message": {"role": "user", "content": format!("Paint the shed {secret}")}}),
        json!({"type": "assistant", "timestamp": "2026-12-25T10:00:01Z", "message": {"id": "m", "content": [{"type": "tool_use", "name": "Write", "input": {"file_path": edited.to_string_lossy()}}]}}),
    ];
    std::fs::write(
        project.join("abc-1.jsonl"),
        format!("{}\n{}\n", lines[0], lines[1]),
    )
    .unwrap();
    let run = |args: &[&str], agent: bool| {
        let mut c = f.command(args);
        c.env("HOME", &home)
            .env("USERPROFILE", &home)
            .env_remove("CLAUDE_CONFIG_DIR")
            .env_remove("CODEX_HOME");
        if agent {
            c.env(claude_rust_core::rail::AGENT_ENV, "1");
        }
        finish(c.spawn().unwrap())
    };
    let ok = |args: &[&str]| {
        let (code, out, err) = run(args, false);
        assert_eq!(code, Some(0), "{args:?}: {out}{err}");
        out
    };
    ok(&["traces", "index"]);
    assert!(
        !ok(&["traces", "search", "shed"]).contains("claude-code"),
        "off at first"
    );
    ok(&["traces", "sources", "claude-code", "on"]);
    ok(&["traces", "index"]);
    let v: Value =
        serde_json::from_str(&ok(&["traces", "search", "paint", "shed", "--json"])).unwrap();
    assert_eq!(v["hits"][0]["key"], "claude-code-abc-1", "{v}");
    assert!(ok(&["traces", "file", "a.txt"]).contains("claude-code-abc-1"));
    let shown = ok(&["traces", "show", "claude-code-abc-1"]);
    assert!(
        shown.contains("Paint the shed") && !shown.contains(&secret),
        "{shown}"
    );
    assert!(ok(&["traces", "days"]).contains("2026-12-25"));
    let receipts = ok(&["traces", "export"]);
    assert!(
        receipts.contains("claude-code-abc-1")
            && !receipts.contains("shed")
            && !receipts.contains("a.txt"),
        "{receipts}"
    );
    for args in [
        &["traces", "search", "shed"][..],
        &["traces", "sources", "codex", "on"],
        &["traces", "export"],
    ] {
        assert_eq!(run(args, true).0, Some(1), "{args:?}");
    }
    let refused: [(&[&str], i32); 6] = [
        (&["traces", "sources", "other", "on"], 2),
        (&["traces", "nope"], 2),
        (&["traces", "search", "--nope"], 2),
        (&["traces", "show", "../../x"], 1),
        (&["traces", "file", "../x"], 1),
        (&["traces", "delete", "--all"], 1),
    ];
    for (args, code) in refused {
        assert_eq!(run(args, false).0, Some(code), "{args:?}");
    }
    ok(&["traces", "delete", "--all", "--yes"]);
    let left: Vec<_> = std::fs::read_dir(f.data.join("develop").join("traces"))
        .unwrap()
        .flatten()
        .filter(|e| e.path().extension().is_some_and(|x| x == "json"))
        .collect();
    assert!(left.is_empty() && project.join("abc-1.jsonl").is_file());
}
