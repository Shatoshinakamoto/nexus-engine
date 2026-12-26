//! File: claude-rust/core/tests/events_cli.rs
//!
//! Purpose: SHP-13 end to end with real processes: `nexus-develop events list|wait` and the MCP tool `events_wait`
//! (crate::event_log). Several processes write the board and the coordinator store at once and every event keeps its
//! own, increasing number; a waiting process is woken by a change another process makes; a bound model sees only its
//! own project.
//! Security: hostile arguments are refused (CWE-20), numbers stay unique under concurrency (CWE-362), a model cannot
//! read another project's events (CWE-639, NIST AC-4). Everything lives in a private folder under the system temp
//! folder and is removed at the end.
//! Dependencies: the built `nexus-develop` binary, serde_json.

use serde_json::{json, Value};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

const A: &str = "th_00000000000000aa";
const B: &str = "th_00000000000000bb";

fn folder(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("nexus-events-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn cmd(d: &Path, args: &[&str]) -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_nexus-develop"));
    c.arg(format!("--nexus-data-dir={}", d.display())).args(args);
    c
}

fn run(d: &Path, args: &[&str]) -> Output {
    cmd(d, args).output().unwrap()
}

/// Runs an `act` command that must work and returns its `value`.
fn act(d: &Path, args: &[&str]) -> Value {
    let o = run(d, args);
    assert!(o.status.success(), "{args:?}: {}", String::from_utf8_lossy(&o.stderr));
    serde_json::from_slice::<Value>(&o.stdout).unwrap()["value"].clone()
}

fn answer(o: &Output) -> Value {
    serde_json::from_slice(&o.stdout).unwrap_or_else(|_| panic!("{}", String::from_utf8_lossy(&o.stdout)))
}

fn project(d: &Path, name: &str) -> String {
    act(d, &["act", "projectCreate", &json!({ "name": name }).to_string()])["id"].as_str().unwrap().to_string()
}

#[test]
fn processes_that_write_at_once_get_unique_increasing_numbers() {
    let d = folder("race");
    let pj = project(&d, "Race");
    act(&d, &["coord", "act", "roleSet", &json!({"projectId": pj, "threadId": A, "role": "coordinator"}).to_string()]);
    let start = answer(&run(&d, &["events", "list", "--json"]))["cursor"].as_str().unwrap().to_string();
    const EACH: usize = 25;
    // Two writers of different stores: they do not share a store lock, only the event file's own lock.
    std::thread::scope(|s| {
        s.spawn(|| {
            for i in 0..EACH {
                act(&d, &["act", "itemAdd", &json!({"projectId": pj, "title": format!("i{i}")}).to_string()]);
            }
        });
        s.spawn(|| {
            for i in 0..EACH {
                act(&d, &["coord", "act", "memoryWrite", &json!({"projectId": pj, "name": format!("n{i}"), "description": "d", "body": "b"}).to_string()]);
            }
        });
    });
    let a = answer(&run(&d, &["events", "list", "--after", &start, "--json"]));
    assert_eq!(a["reset"], false, "{a}");
    let first: u64 = start.split(':').nth(1).unwrap().parse().unwrap();
    let seqs: Vec<u64> = a["events"].as_array().unwrap().iter().map(|e| e["seq"].as_u64().unwrap()).collect();
    assert_eq!(seqs, (first + 1..=first + 2 * EACH as u64).collect::<Vec<_>>());
    std::fs::remove_dir_all(&d).unwrap();
}

#[test]
fn a_waiting_process_is_woken_by_another_and_exit_codes_tell_scripts() {
    let d = folder("wait");
    let pj = project(&d, "Wait");
    act(&d, &["coord", "act", "roleSet", &json!({"projectId": pj, "threadId": A, "role": "coordinator"}).to_string()]);
    let cursor = answer(&run(&d, &["events", "list", "--json"]))["cursor"].as_str().unwrap().to_string();
    assert_eq!(run(&d, &["events", "wait", "--after", &cursor, "--timeout", "0"]).status.code(), Some(3));
    let t = Instant::now();
    let waiter = cmd(&d, &["events", "wait", "--after", &cursor, "--thread", A, "--kinds", "message", "--timeout", "60", "--json"])
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    std::thread::sleep(Duration::from_millis(300));
    act(&d, &["act", "itemAdd", &json!({"projectId": pj, "title": "not a message"}).to_string()]);
    act(&d, &["coord", "act", "personSay", &json!({"projectId": pj, "to": A, "text": "PRIVATE-WORDS"}).to_string()]);
    let o = waiter.wait_with_output().unwrap();
    assert_eq!(o.status.code(), Some(0));
    assert!(t.elapsed() < Duration::from_secs(30));
    let v = answer(&o);
    assert_eq!(v["events"][0]["action"], "message", "{v}");
    assert!(!v.to_string().contains("PRIVATE"));
    // A lost file: old cursors are told, with their own exit code.
    std::fs::remove_file(d.join("develop").join("events.jsonl")).unwrap();
    assert_eq!(run(&d, &["events", "wait", "--after", &cursor, "--timeout", "0"]).status.code(), Some(4));
    for bad in [&["events"][..], &["events", "list", "--after", "../../x"], &["events", "wait", "--project", "; rm -rf /"]] {
        assert_eq!(run(&d, bad).status.code(), Some(2), "{bad:?}");
    }
    std::fs::remove_dir_all(&d).unwrap();
}

#[test]
fn a_bound_model_sees_only_its_own_project() {
    let d = folder("mcp");
    let (p1, p2) = (project(&d, "One"), project(&d, "Two"));
    for (t, p) in [(A, &p1), (B, &p2)] {
        act(&d, &["coord", "act", "roleSet", &json!({"projectId": p, "threadId": t, "role": "coordinator"}).to_string()]);
    }
    let start = answer(&run(&d, &["events", "list", "--json"]))["cursor"].as_str().unwrap().to_string();
    for (t, p) in [(A, &p1), (B, &p2)] {
        act(&d, &["coord", "act", "personSay", &json!({"projectId": p, "to": t, "text": "x"}).to_string()]);
    }
    let ask = |args: &[&str], tool: &str, arguments: Value| {
        let mut c = cmd(&d, args).stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().unwrap();
        let m = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": tool, "arguments": arguments}});
        writeln!(c.stdin.take().unwrap(), "{m}").unwrap();
        serde_json::from_slice::<Value>(&c.wait_with_output().unwrap().stdout).unwrap()
    };
    let bound = format!("--thread={A}");
    let r = ask(&["mcp", &bound], "events_wait", json!({"after": start, "timeoutSecs": 0, "project": p2, "projectId": p2}));
    let v: Value = serde_json::from_str(r["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    let ev = v["events"].as_array().unwrap();
    assert!(!ev.is_empty() && ev.iter().all(|e| e["project"] == p1.as_str()), "{v}");
    assert!(!v.to_string().contains(&p2) && !v.to_string().contains(B));
    // Not bound: no such tool. A thread nobody knows: refused, not everything.
    assert!(ask(&["mcp"], "events_wait", json!({}))["error"].is_object());
    let r = ask(&["mcp", "--thread=th_00000000000000cc"], "events_wait", json!({"timeoutSecs": 0}));
    assert_eq!(r["result"]["isError"], true, "{r}");
    std::fs::remove_dir_all(&d).unwrap();
}
