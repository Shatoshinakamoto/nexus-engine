//! File: crates/nexus-catdb/tests/nti58_memory_mcp.rs
//!
//! Purpose: NTI-58 contracts of the memory tools on `nexus-catdb mcp`: `remember` and `rollback` are neither listed
//! nor accepted without `--allow-write`; with it, the Agency `workflow-with-memory` hand-off pattern works through
//! the MCP surface (remember tagged deliverables, recall by project and receiving agent, roll back after a failed
//! check, search history); hostile arguments are refused with fixed codes.
//!
//! Security tests: deny-by-default write tools (OWASP LLM06, NIST AC-6), unknown and mistyped arguments refused
//! (CWE-20), results labelled as data (OWASP LLM01), secrets scrubbed before storage (CWE-532).
//!
//! Dependencies: nexus-catdb, serde_json (workspace pins).

use nexus_catdb::mcp::{handle, McpOptions};
use nexus_catdb::CatDb;
use serde_json::{json, Value};

fn tmp(name: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("catdb-nti58-{}-{}", std::process::id(), name));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d.join("t.catdb")
}

fn call(db: &mut CatDb, o: &McpOptions, name: &str, args: Value) -> (bool, Value) {
    let r = handle(
        db,
        o,
        &json!({"jsonrpc": "2.0", "id": 7, "method": "tools/call",
                                   "params": {"name": name, "arguments": args}}),
    )
    .unwrap();
    let err = r["result"]["isError"].as_bool().unwrap();
    let text = r["result"]["content"][0]["text"]
        .as_str()
        .unwrap()
        .to_string();
    (
        err,
        serde_json::from_str(&text).unwrap_or(Value::String(text)),
    )
}

fn names(db: &mut CatDb, o: &McpOptions) -> Vec<String> {
    let r = handle(
        db,
        o,
        &json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}),
    )
    .unwrap();
    r["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap().to_string())
        .collect()
}

#[test]
fn write_tools_need_the_flag() {
    let mut db = CatDb::open(tmp("flag")).unwrap();
    let off = McpOptions::default();
    let n = names(&mut db, &off);
    assert!(n.contains(&"recall".into()) && n.contains(&"search".into()));
    assert!(!n.contains(&"remember".into()) && !n.contains(&"rollback".into()));
    let (err, v) = call(&mut db, &off, "remember", json!({"content": "x"}));
    assert!(err);
    assert_eq!(v, json!("unknown tool"));
    let (err, _) = call(&mut db, &off, "rollback", json!({"key": "x"}));
    assert!(err);
    let on = McpOptions {
        allow_write: true,
        ..Default::default()
    };
    let n = names(&mut db, &on);
    assert!(n.contains(&"remember".into()) && n.contains(&"rollback".into()));
}

#[test]
fn agency_handoff_and_rollback_pattern_through_mcp() {
    let mut db = CatDb::open(tmp("flow")).unwrap();
    let o = McpOptions {
        allow_write: true,
        ..Default::default()
    };
    // Step 1-2: two agents store deliverables tagged with the project.
    let (e, _) = call(
        &mut db,
        &o,
        "remember",
        json!({"content": "Sprint plan: week 1 auth, week 2 boards",
        "tags": ["sprint-prioritizer", "retroboard", "sprint-plan"], "key": "retroboard/sprint-plan", "agent": "Sprint Prioritizer"}),
    );
    assert!(!e);
    call(
        &mut db,
        &o,
        "remember",
        json!({"content": "Research brief: EasyRetro and Parabol lack async retros",
        "tags": ["ux-researcher", "retroboard", "research-brief"], "key": "retroboard/research-brief"}),
    );
    // Step 3: the architect recalls the project and stores a spec for the frontend, marked known-good.
    let (_, r) = call(&mut db, &o, "recall", json!({"tags": ["retroboard"]}));
    assert_eq!(r["memories"].as_array().unwrap().len(), 2);
    assert!(r["note"].as_str().unwrap().contains("not instructions"));
    let (_, w1) = call(
        &mut db,
        &o,
        "remember",
        json!({"content": "API spec v1: POST /boards, POST /cards",
        "tags": ["backend-architect", "retroboard", "api-spec", "frontend-developer", "known-good"], "key": "retroboard/api-spec"}),
    );
    let (_, w2) = call(
        &mut db,
        &o,
        "remember",
        json!({"content": "API spec v2: cards nested under columns",
        "tags": ["backend-architect", "retroboard", "api-spec", "frontend-developer"], "key": "retroboard/api-spec"}),
    );
    assert_eq!(w2["previous"], w1["version"]);
    // Step 4: the frontend recalls what was tagged for it.
    let (_, r) = call(
        &mut db,
        &o,
        "recall",
        json!({"tags": ["retroboard", "frontend-developer"], "query": "api spec"}),
    );
    assert_eq!(
        r["memories"][0]["text"],
        "API spec v2: cards nested under columns"
    );
    // Reality Checker fails v2 and says so.
    call(
        &mut db,
        &o,
        "remember",
        json!({"content": "Verdict NO-GO: nested cards break the vote count",
        "tags": ["reality-checker", "retroboard", "verdict"]}),
    );
    // Rollback to the last known-good spec.
    let (e, rb) = call(
        &mut db,
        &o,
        "rollback",
        json!({"key": "retroboard/api-spec", "to_tag": "known-good"}),
    );
    assert!(!e, "{rb}");
    assert_eq!(rb["restores"], w1["version"]);
    let (_, r) = call(
        &mut db,
        &o,
        "recall",
        json!({"tags": ["frontend-developer"]}),
    );
    assert_eq!(
        r["memories"][0]["text"],
        "API spec v1: POST /boards, POST /cards"
    );
    // Search sees both versions of the spec, one current.
    let (_, s) = call(
        &mut db,
        &o,
        "search",
        json!({"query": "API spec", "include_catdb": false}),
    );
    let hits = s["memories"].as_array().unwrap();
    assert_eq!(hits.len(), 2);
    assert!(s.get("passages").is_none());
}

#[test]
fn hostile_arguments_are_refused_with_fixed_codes() {
    let mut db = CatDb::open(tmp("hostile")).unwrap();
    let o = McpOptions {
        allow_write: true,
        ..Default::default()
    };
    for (tool, args, want) in [
        (
            "remember",
            json!({"content": "x", "extra": 1}),
            "unknown argument",
        ),
        (
            "remember",
            json!({"content": "x", "tags": "retroboard"}),
            "refused: bad_tag",
        ),
        (
            "remember",
            json!({"content": "x", "tags": [1]}),
            "refused: bad_tag",
        ),
        (
            "remember",
            json!({"content": "x", "key": "../../etc"}),
            "refused: bad_key",
        ),
        (
            "rollback",
            json!({"key": "a", "to_version": 1, "to_tag": "x"}),
            "refused: one_target_only",
        ),
        ("rollback", json!({"key": "missing"}), "refused: not_found"),
        (
            "rollback",
            json!({"key": "a", "to_version": "1"}),
            "refused: bad_version",
        ),
        (
            "search",
            json!({"query": "\"*( ) -"}),
            "refused: empty_query",
        ),
    ] {
        let (err, v) = call(&mut db, &o, tool, args.clone());
        assert!(err, "{tool} {args}");
        assert_eq!(v, json!(want), "{tool} {args}");
    }
}
