//! File: claude-rust/core/tests/shp19_needs_you.rs
//! Purpose: SHP-19 with the real `nexus-develop` program: exit codes, answering, several programs that snooze at once, and
//!          an agent that may look but not answer.
//! Security: CWE-362 (shared file), NIST AC-6 (answers are the person's). Private temp folder, no network.

use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use claude_rust_core::coord::{CoordStore, Who};
use serde_json::{json, Value};

struct Data(PathBuf);
impl Drop for Data {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn thread(n: usize) -> String {
    format!("th_{n:016x}")
}

/// `n` threads that each asked one question.
fn data(n: usize) -> Data {
    let d = Data(std::env::temp_dir().join(format!(
        "nexus-ny-{}",
        claude_rust_core::rng::random_hex(6).unwrap()
    )));
    let c = CoordStore::new(d.0.join("develop"));
    for i in 1..=n {
        let who = Who::Model { thread: thread(i) };
        c.act(
            &who,
            "roleSet",
            &json!({"projectId": "pj_00000000000000aa", "title": format!("T{i}")}),
        )
        .unwrap();
        c.act(
            &who,
            "send",
            &json!({"to": "person", "text": "Which one?", "reason": "question"}),
        )
        .unwrap();
    }
    d
}

fn command(d: &Path, args: &[&str]) -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_nexus-develop"));
    c.arg(format!("--nexus-data-dir={}", d.display()))
        .arg("needs-you")
        .args(args)
        .env_remove("NEXUS_AGENT_RUN")
        .env_remove("NEXUS_BUDGET_ID")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    c
}

fn run(d: &Path, args: &[&str]) -> Output {
    command(d, args).output().unwrap()
}

fn rows(d: &Path) -> Vec<Value> {
    serde_json::from_slice::<Value>(&run(d, &["--json"]).stdout).unwrap()["rows"]
        .as_array()
        .unwrap()
        .clone()
}

#[test]
fn the_list_says_with_its_exit_code_whether_something_waits() {
    let d = data(1);
    let o = run(&d.0, &[]);
    assert_eq!(o.status.code(), Some(3));
    assert!(String::from_utf8_lossy(&o.stdout).contains("WAITS FOR YOU"));
    let key = rows(&d.0)[0]["key"].as_str().unwrap().to_string();

    // An agent may look, and nothing else.
    for args in [
        &["answer", key.as_str(), "this one"][..],
        &["snooze", key.as_str()],
        &["wake", key.as_str()],
    ] {
        for var in ["NEXUS_AGENT_RUN", "NEXUS_BUDGET_ID"] {
            let o = command(&d.0, args).env(var, "1").output().unwrap();
            assert_eq!(o.status.code(), Some(1), "{args:?}");
        }
    }
    assert_eq!(
        command(&d.0, &[])
            .env("NEXUS_AGENT_RUN", "1")
            .output()
            .unwrap()
            .status
            .code(),
        Some(3)
    );

    assert_eq!(
        run(&d.0, &["answer", &key, "the", "second", "one"])
            .status
            .code(),
        Some(0)
    );
    assert_eq!(run(&d.0, &[]).status.code(), Some(0));
    let m = CoordStore::new(d.0.join("develop"))
        .load()
        .unwrap()
        .messages;
    assert_eq!(
        (
            m.last().unwrap().from.as_str(),
            m.last().unwrap().text.as_str()
        ),
        ("person", "the second one")
    );
    for bad in [
        &["answer"][..],
        &["snooze"],
        &["--project", "x"],
        &["--unknown"],
        &["snooze", "a", "--for"],
    ] {
        assert_eq!(run(&d.0, bad).status.code(), Some(2), "{bad:?}");
    }
}

#[test]
fn programs_that_snooze_at_once_lose_nothing() {
    let d = data(8);
    let keys: Vec<String> = rows(&d.0)
        .iter()
        .map(|r| r["key"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(keys.len(), 8);
    let kids: Vec<_> = keys
        .iter()
        .map(|k| {
            command(&d.0, &["snooze", k, "--for", "2h"])
                .spawn()
                .unwrap()
        })
        .collect();
    for k in kids {
        let o = k.wait_with_output().unwrap();
        assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    }
    assert_eq!(rows(&d.0).len(), 0);
    assert_eq!(run(&d.0, &["wake", &keys[0]]).status.code(), Some(0));
    assert_eq!(rows(&d.0).len(), 1);
}
