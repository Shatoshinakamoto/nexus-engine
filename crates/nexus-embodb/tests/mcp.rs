//! File: crates/nexus-embodb/tests/mcp.rs
//!
//! Purpose: EMB-4 MCP server tests: tools listed per faculty, write tools hidden and refused without
//! `--allow-write`, unknown arguments refused, an end-to-end agent flow (observe screens, record actions,
//! plan; add/start/finish tasks; find/read/replace code), and the real CLI over stdio.
//!
//! Security tests: OWASP LLM06 / NIST AC-6 (deny by default), CWE-20 (unknown/missing arguments),
//! CWE-400 (oversized message line refused by the CLI).

use std::io::Write;
use std::process::{Command, Stdio};

use nexus_embodb::atlas::Atlas;
use nexus_embodb::codegraph::CodeGraph;
use nexus_embodb::ledger::Ledger;
use nexus_embodb::mcp::Server;
use serde_json::{json, Value};

fn call(s: &mut Server, name: &str, args: Value) -> Value {
    let r = s.handle(&json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": name, "arguments": args}})).unwrap();
    let res = &r["result"];
    if res["isError"] == json!(true) {
        let t: Value = serde_json::from_str(res["content"][0]["text"].as_str().unwrap()).unwrap();
        return json!({"error": t["error"]});
    }
    res["structuredContent"].clone()
}

fn names(s: &mut Server) -> Vec<String> {
    let r = s
        .handle(&json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}))
        .unwrap();
    r["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap().to_string())
        .collect()
}

#[test]
fn deny_by_default() {
    let mut s = Server {
        atlas: Some(Atlas::memory().unwrap()),
        ledger: Some(Ledger::memory().unwrap()),
        code: None,
        skills: None,
        allow_write: false,
    };
    let n = names(&mut s);
    assert!(n.contains(&"atlas_plan".to_string()) && n.contains(&"task_next".to_string()));
    assert!(
        !n.iter().any(|x| x.starts_with("code_")),
        "code tools only when a root is configured"
    );
    assert!(!n.contains(&"task_add".to_string()) && !n.contains(&"atlas_observe".to_string()));
    assert_eq!(
        call(&mut s, "task_add", json!({"title": "x"})),
        json!({"error": "unknown_tool"})
    );
    assert_eq!(
        call(&mut s, "code_find", json!({"name": "x"})),
        json!({"error": "not_configured"})
    );
    assert_eq!(
        call(&mut s, "task_next", json!({"limit": 2, "evil": true})),
        json!({"error": "bad_arguments"})
    );
    assert_eq!(
        call(&mut s, "atlas_affordances", json!({})),
        json!({"error": "bad_arguments"})
    );
    // Notifications get no answer; unknown methods get -32601.
    assert!(s
        .handle(&json!({"jsonrpc": "2.0", "method": "notifications/initialized"}))
        .is_none());
    let r = s
        .handle(&json!({"jsonrpc": "2.0", "id": 9, "method": "resources/list"}))
        .unwrap();
    assert_eq!(r["error"]["code"], json!(-32601));
}

#[test]
fn agent_flow_over_all_faculties() {
    let root = std::env::temp_dir().join(format!("embodb-mcp-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    std::fs::write(root.join("lib.rs"), "pub fn add(a: i32, b: i32) -> i32 {\n    a - b\n}\n\npub fn twice(x: i32) -> i32 {\n    add(x, x)\n}\n").unwrap();
    let code = CodeGraph::open(&root, None).unwrap();
    code.index().unwrap();
    let mut s = Server {
        atlas: Some(Atlas::memory().unwrap()),
        ledger: Some(Ledger::memory().unwrap()),
        code: Some(code),
        skills: None,
        allow_write: true,
    };

    // Hands + eyes: observe two screens, record the action, plan by label.
    let home = call(
        &mut s,
        "atlas_observe",
        json!({"app": "editor", "tree": {"role": "window", "name": "Main", "children": [{"role": "button", "name": "Settings"}]}}),
    );
    let set = call(
        &mut s,
        "atlas_observe",
        json!({"app": "editor", "tree": {"role": "window", "name": "Settings", "children": [{"role": "checkbox", "name": "Dark mode"}]}}),
    );
    let (h, st) = (home["id"].as_str().unwrap(), set["id"].as_str().unwrap());
    assert_eq!(
        call(
            &mut s,
            "atlas_record",
            json!({"from": h, "action": {"kind": "click", "target": "button:Settings"}, "to": st, "ok": true})
        ),
        json!({"recorded": true})
    );
    call(
        &mut s,
        "atlas_label",
        json!({"state": st, "label": "settings"}),
    );
    let plan = call(
        &mut s,
        "atlas_plan",
        json!({"from": h, "app": "editor", "goal_label": "settings"}),
    );
    assert_eq!(
        plan["route"]["steps"][0]["action"]["target"],
        json!("button:Settings")
    );
    assert_eq!(
        call(
            &mut s,
            "atlas_record",
            json!({"from": h, "action": {"kind": "sudo", "target": ""}, "to": st, "ok": true})
        )["error"],
        json!("bad_action")
    );

    // Working brain: plan two steps, second after first.
    let fix = call(
        &mut s,
        "task_add",
        json!({"title": "Fix add()", "check": "cargo test"}),
    )["id"]
        .as_i64()
        .unwrap();
    let doc = call(
        &mut s,
        "task_add",
        json!({"title": "Document add()", "needs": [fix]}),
    )["id"]
        .as_i64()
        .unwrap();
    assert_eq!(
        call(&mut s, "task_next", json!({}))["ready"][0]["id"],
        json!(fix)
    );
    let lease = call(&mut s, "task_start", json!({"id": fix}));

    // Craft: find, read, replace one symbol.
    let found = call(&mut s, "code_find", json!({"name": "add"}));
    let handle = found["symbols"][0]["handle"].as_str().unwrap().to_string();
    assert_eq!(
        call(&mut s, "code_refs", json!({"name": "add"}))["refs"],
        json!([{"path": "lib.rs", "line": 6}])
    );
    let read = call(&mut s, "code_read", json!({"handle": handle}));
    assert!(read["file_content"].as_str().unwrap().contains("a - b"));
    let sha = read["symbol"]["sha256"].as_str().unwrap();
    let rep = call(
        &mut s,
        "code_replace",
        json!({"handle": handle, "sha256": sha, "text": "pub fn add(a: i32, b: i32) -> i32 {\n    a + b\n}"}),
    );
    assert!(rep["edit"].as_i64().unwrap() >= 1);
    assert!(std::fs::read_to_string(root.join("lib.rs"))
        .unwrap()
        .contains("a + b"));
    assert!(std::fs::read_to_string(root.join("lib.rs"))
        .unwrap()
        .contains("add(x, x)"));

    let fin = call(
        &mut s,
        "task_finish",
        json!({"id": fix, "token": lease["token"], "ok": true, "result": "tests pass"}),
    );
    assert_eq!(fin["next"][0]["id"], json!(doc));
    let status = call(&mut s, "task_status", json!({}));
    assert_eq!(
        status["checklist"],
        json!("✓ Fix add()\n○ Document add()\n")
    );
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn cli_stdio_server() {
    let dir = std::env::temp_dir().join(format!("embodb-cli-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_nexus-embodb"))
        .args(["mcp", "--tasks"])
        .arg(dir.join("t.ledger"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let stdin = child.stdin.as_mut().unwrap();
        writeln!(
            stdin,
            "{}",
            json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
        )
        .unwrap();
        writeln!(stdin, "not json").unwrap();
        // Oversized line (> 4 MiB) is refused, and the server keeps going.
        let big = "x".repeat((4 << 20) + 10);
        writeln!(stdin, "{big}").unwrap();
        writeln!(
            stdin,
            "{}",
            json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        )
        .unwrap();
    }
    let out = child.wait_with_output().unwrap();
    let lines: Vec<Value> = String::from_utf8(out.stdout)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(lines.len(), 4);
    assert_eq!(
        lines[0]["result"]["serverInfo"]["name"],
        json!("nexus-embodb")
    );
    assert_eq!(lines[1]["error"]["code"], json!(-32700));
    assert_eq!(lines[2]["error"]["message"], json!("message too large"));
    let tools: Vec<&str> = lines[3]["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    assert_eq!(tools, vec!["task_next", "task_status"]);
    let _ = std::fs::remove_dir_all(&dir);
}
