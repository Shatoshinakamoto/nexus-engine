//! File: claude-rust/core/tests/shp20_automations.rs
//! Purpose: SHP-20 with the real `nexus-develop` program: several programs change the store at once, approving needs a
//!          terminal, an agent can nudge and nothing else, and a whole run talks to a fake model server.
//! Security: CWE-362 (shared store), CWE-862 and NIST AC-6 (who may do what), CWE-770 (one budget). Loopback only.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use claude_rust_core::automations::Automations;
use claude_rust_core::develop::{Actor, DevelopStore};
use serde_json::{json, Value};

struct Data(PathBuf);
impl Data {
    fn new() -> Data {
        let d = std::env::temp_dir().join(format!(
            "nexus-au-{}",
            claude_rust_core::rng::random_hex(6).unwrap()
        ));
        std::fs::create_dir_all(d.join("proj")).unwrap();
        Data(d.canonicalize().unwrap())
    }
}
impl Drop for Data {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn program(data: &Path, args: &[&str]) -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_nexus-develop"));
    c.arg(format!("--nexus-data-dir={}", data.display()))
        .arg("automation")
        .args(args)
        .env_remove("NEXUS_AGENT_RUN")
        .env_remove("NEXUS_BUDGET_ID")
        .env_remove("NEXUS_API_KEY")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    c
}
fn text(o: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    )
}

/// A definition with one agent step at `endpoint`, in a file.
fn definition(d: &Data, endpoint: &str) -> PathBuf {
    let store = DevelopStore::new(d.0.join("develop"));
    let pj = store
        .act(Actor::Person, "projectCreate", &json!({ "name": "P" }))
        .unwrap()
        .0["id"]
        .clone();
    let v = json!({ "version": 1, "name": "Risks", "project": pj, "folder": d.0.join("proj"),
        "steps": [{ "agent": { "prompt": "List the risks.", "endpoint": endpoint, "model": "m" } }],
        "caps": { "tokens": 20_000, "seconds": 60 } });
    let f = d.0.join("a.json");
    std::fs::write(&f, v.to_string()).unwrap();
    f
}

#[test]
fn programs_that_write_at_once_lose_nothing() {
    let d = Data::new();
    let f = definition(&d, "http://127.0.0.1:9");
    let kids: Vec<_> = (0..8)
        .map(|_| {
            program(&d.0, &["add", f.to_str().unwrap()])
                .spawn()
                .unwrap()
        })
        .collect();
    for k in kids {
        let o = k.wait_with_output().unwrap();
        assert!(o.status.success(), "{}", text(&o));
    }
    assert_eq!(Automations::new(&d.0).list(None).unwrap().len(), 8);
}

#[test]
fn approving_needs_a_terminal_and_an_agent_can_only_nudge() {
    let d = Data::new();
    let f = definition(&d, "http://127.0.0.1:9");
    let id = String::from_utf8(
        program(&d.0, &["add", f.to_str().unwrap()])
            .output()
            .unwrap()
            .stdout,
    )
    .unwrap()
    .lines()
    .next()
    .unwrap()
    .to_string();
    let o = program(&d.0, &["approve", &id]).output().unwrap();
    assert_eq!(o.status.code(), Some(1));
    assert!(
        text(&o).contains("List the risks.") && text(&o).contains("needs a terminal"),
        "{}",
        text(&o)
    );
    for (k, v) in [
        ("NEXUS_AGENT_RUN", "1"),
        ("NEXUS_BUDGET_ID", "bg_0123456789abcdef"),
    ] {
        for args in [
            vec!["add", f.to_str().unwrap()],
            vec!["update", &id, f.to_str().unwrap()],
            vec!["approve", &id],
            vec!["run", &id],
            vec!["run-due"],
            vec!["pause", &id],
            vec!["resume", &id],
            vec!["dismiss", &id],
            vec!["rm", &id],
        ] {
            let o = program(&d.0, &args).env(k, v).output().unwrap();
            assert_eq!(o.status.code(), Some(1), "{args:?}: {}", text(&o));
            assert!(text(&o).contains("An agent cannot do this"), "{args:?}");
        }
        assert!(program(&d.0, &["nudge", &id, "tests are red"])
            .env(k, v)
            .output()
            .unwrap()
            .status
            .success());
    }
    let a = Automations::new(&d.0).get(&id).unwrap();
    assert_eq!(
        (a.runs.len(), a.question.unwrap().note.as_str()),
        (0, "tests are red")
    );
    assert_eq!(
        program(&d.0, &["run", "$(id)"])
            .output()
            .unwrap()
            .status
            .code(),
        Some(1)
    );
    assert_eq!(
        program(&d.0, &["launch", &id])
            .output()
            .unwrap()
            .status
            .code(),
        Some(2)
    );
}

#[test]
fn a_run_talks_to_the_server_within_its_budget() {
    let server = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", server.local_addr().unwrap());
    let serve = std::thread::spawn(move || {
        let (mut s, _) = server.accept().unwrap();
        let mut got = Vec::new();
        let mut buf = [0u8; 4096];
        // Head, then as many bytes as it announces.
        let want = loop {
            let n = s.read(&mut buf).unwrap();
            got.extend_from_slice(&buf[..n]);
            let t = String::from_utf8_lossy(&got).to_ascii_lowercase();
            if let Some(end) = t.find("\r\n\r\n") {
                let len: usize = t
                    .lines()
                    .find_map(|l| l.strip_prefix("content-length:"))
                    .unwrap()
                    .trim()
                    .parse()
                    .unwrap();
                break end + 4 + len;
            }
        };
        while got.len() < want {
            let n = s.read(&mut buf).unwrap();
            got.extend_from_slice(&buf[..n]);
        }
        let body = json!({ "choices": [{ "message": { "content": "DONE: no risks" } }], "usage": { "prompt_tokens": 40, "completion_tokens": 2 } }).to_string();
        write!(s, "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}", body.len()).unwrap();
        String::from_utf8_lossy(&got).into_owned()
    });
    let d = Data::new();
    let f = definition(&d, &url);
    let store = Automations::new(&d.0);
    let a = store
        .save(None, &std::fs::read_to_string(f).unwrap())
        .unwrap();
    store.approve(&a.id, &a.definition.sha256()).unwrap();
    let o = program(&d.0, &["run", &a.id, "--json"]).output().unwrap();
    assert_eq!(o.status.code(), Some(0), "{}", text(&o));
    let r: Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(
        (&r["result"], &r["tokens"], &r["trigger"]),
        (&json!("passed"), &json!(42), &json!("person"))
    );
    assert!(serve.join().unwrap().contains("List the risks."));
    let o = program(&d.0, &["log", &a.id]).output().unwrap();
    assert!(text(&o).contains("no risks"), "{}", text(&o));
}
