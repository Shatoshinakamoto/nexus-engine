//! File: claude-rust/core/tests/shp17_person_first.rs
//!
//! Purpose: SHP-17 end to end through the real `nexus-develop` program: the person's take-over, the emergency stop,
//! Resume and the read-only `coord queue` view, with a model bound to its thread over MCP; and several processes
//! writing the same store at once.
//! Inputs: a temporary data folder. Outputs: assertions only; the folder is removed.
//! Security: proves deny-by-default for a model (NIST AC-3, AC-6; CWE-269: no thread becomes "human"), refusal of
//! hostile flag values (CWE-20) and no lost update between processes (CWE-362).

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use serde_json::{json, Value};

const PJ: &str = "pj_00000000000000aa";

struct Data(PathBuf);
impl Drop for Data {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn data(tag: &str) -> Data {
    let d = std::env::temp_dir().join(format!("nexus-shp17-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    Data(d)
}

fn command(dir: &Path, args: &[&str]) -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_nexus-develop"));
    c.arg(format!("--nexus-data-dir={}", dir.display()))
        .args(args);
    c
}

fn run(dir: &Path, args: &[&str]) -> Output {
    command(dir, args).output().unwrap()
}

/// One action as the person; returns its value.
fn act(dir: &Path, action: &str, p: Value) -> Value {
    let o = run(dir, &["coord", "act", action, &p.to_string()]);
    assert!(
        o.status.success(),
        "{action}: {}",
        String::from_utf8_lossy(&o.stderr)
    );
    serde_json::from_slice::<Value>(&o.stdout).unwrap()["value"].clone()
}

/// One coordinator tool call as the thread `t` over MCP; returns the raw answer text.
fn as_thread(dir: &Path, t: &str, extra: &[&str], action: &str, p: Value) -> String {
    let bind = format!("--thread={t}");
    let mut args = vec![bind.as_str()];
    args.extend(extra);
    args.push("mcp");
    let mut child = command(dir, &args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let call = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": {"name": "coord_act", "arguments": {"action": action, "payload": p}}});
    writeln!(child.stdin.take().unwrap(), "{call}").unwrap();
    String::from_utf8(child.wait_with_output().unwrap().stdout).unwrap()
}

fn queue(dir: &Path) -> Value {
    let o = run(dir, &["coord", "queue", "--project", PJ, "--json"]);
    assert!(o.status.success());
    serde_json::from_slice::<Value>(&o.stdout).unwrap()["resources"][0].clone()
}

#[test]
fn person_takes_over_stops_and_resumes_from_the_command_line() {
    let d = data("e2e");
    let dir = &d.0;
    let (w1, w2) = ("th_0000000000000001", "th_0000000000000002");
    let rs = act(
        dir,
        "resourceCreate",
        json!({"projectId": PJ, "name": "Owner PC", "takeover": true}),
    );
    let rs = rs["id"].as_str().unwrap().to_string();
    for t in [w1, w2] {
        as_thread(
            dir,
            t,
            &[],
            "roleSet",
            json!({"projectId": PJ, "title": "worker"}),
        );
    }
    // A model cannot be human; an unattended session is automation even when it asks for agent.
    let out = as_thread(
        dir,
        w1,
        &[],
        "queueJoin",
        json!({"resourceId": rs, "class": "human"}),
    );
    assert!(out.contains("Only the person joins as human"), "{out}");
    as_thread(dir, w1, &[], "queueJoin", json!({"resourceId": rs}));
    as_thread(
        dir,
        w2,
        &["--class=automation"],
        "queueJoin",
        json!({"resourceId": rs, "class": "agent"}),
    );
    let q = queue(dir);
    assert_eq!(q["holders"][0]["class"], "agent");
    assert_eq!(q["waiters"][0]["class"], "automation");

    let r = act(
        dir,
        "queueJoin",
        json!({"resourceId": rs, "note": "using the PC"}),
    );
    assert_eq!(
        (&r["granted"], &r["movedAside"]),
        (&json!(true), &json!([w1]))
    );
    // The moved thread learns it with its next tool call.
    let out = as_thread(dir, w1, &[], "statusSet", json!({"status": "working"}));
    assert!(
        out.contains("moved-aside") && out.contains("stop using Owner PC now"),
        "{out}"
    );
    let q = queue(dir);
    assert_eq!(q["holders"][0]["threadId"], "person");
    assert_eq!(q["waiters"][0]["threadId"], w1);
    assert_eq!(q["movedAside"], json!([{"threadId": w1, "times": 1}]));

    act(dir, "resourceStop", json!({"resourceId": rs}));
    let text = String::from_utf8(run(dir, &["coord", "queue", "--project", PJ]).stdout).unwrap();
    assert!(
        text.contains("STOPPED by the person") && text.contains("[automation]"),
        "{text}"
    );
    assert_eq!(
        act(dir, "resourceResume", json!({"resourceId": rs}))["notified"],
        json!([w1])
    );
}

#[test]
fn hostile_flags_are_refused() {
    let d = data("flags");
    for bad in [
        &["coord", "queue"][..],
        &["coord", "queue", "--project"],
        &["coord", "queue", "--project", "../../etc"],
        &[
            "coord",
            "queue",
            "--project",
            PJ,
            "--resource",
            "x\u{1b}[2J",
        ],
        &["coord", "queue", "--project", PJ, "--jsno"],
        &["--class=human", "coord", "queue", "--project", PJ],
    ] {
        let o = run(&d.0, bad);
        assert_eq!(o.status.code(), Some(2), "{bad:?}");
        assert!(!o.stderr.contains(&0x1b), "no raw escape codes (CWE-150)");
    }
    let unknown = [
        "coord",
        "queue",
        "--project",
        PJ,
        "--resource",
        "rs_00000000000000ff",
    ];
    assert_eq!(run(&d.0, &unknown).status.code(), Some(1));
}

#[test]
fn processes_joining_at_once_lose_nothing_and_never_share_one_unit() {
    let d = data("race");
    let dir = &d.0;
    let rs = act(
        dir,
        "resourceCreate",
        json!({"projectId": PJ, "name": "PC", "takeover": true}),
    );
    let rs = rs["id"].as_str().unwrap().to_string();
    let ids: Vec<String> = (1..=6).map(|i| format!("th_{i:016x}")).collect();
    for t in &ids {
        as_thread(dir, t, &[], "roleSet", json!({"projectId": PJ}));
    }
    let mut kids: Vec<_> = ids
        .iter()
        .map(|t| {
            let p = json!({"resourceId": rs, "threadId": t}).to_string();
            command(dir, &["coord", "act", "queueJoin", &p])
                .stdout(Stdio::null())
                .spawn()
                .unwrap()
        })
        .collect();
    let p = json!({"resourceId": rs}).to_string();
    kids.push(
        command(dir, &["coord", "act", "queueJoin", &p])
            .stdout(Stdio::null())
            .spawn()
            .unwrap(),
    );
    for mut k in kids {
        assert!(k.wait().unwrap().success());
    }
    let q = queue(dir);
    assert_eq!(q["holders"].as_array().unwrap().len(), 1);
    assert_eq!(q["holders"][0]["threadId"], "person");
    assert_eq!(q["waiters"].as_array().unwrap().len(), 6);
}
