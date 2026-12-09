//! File: crates/nexus-catdb/tests/lessons.rs
//!
//! Purpose: contracts of the LRN-1 experience memory and the LRN-2 MCP tools: failures with different values group
//! into one lesson; a fix is learned, verified, then consolidated with the raw errors cleared; the summary routes as
//! context; a failure after a fix is a regression; storage stays bounded in a failure storm; old lessons settle;
//! secrets never reach the file; write tools are off by default.
//!
//! Security tests: secret scrubbing checked on the raw SQLite file (CWE-532), storm caps (CWE-400/CWE-770),
//! bad tool / signature / status labels (CWE-20), MCP write tools absent and refused without the flag (OWASP LLM06),
//! model cannot claim `person` as fix source (CWE-639).
//!
//! Dependencies: nexus-catdb, rusqlite (raw file inspection), serde_json (workspace pins).

use nexus_catdb::lessons::LessonLimits;
use nexus_catdb::mcp::{handle, McpOptions};
use nexus_catdb::{CatDb, CatDbError};
use serde_json::{json, Value};

const DAY: i64 = 86_400;
const T0: i64 = 1_765_238_400; // 2025-12-09

fn tmp(name: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("catdb-lessons-{}-{}", std::process::id(), name));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d.join("t.catdb")
}

#[test]
fn failure_fix_verify_clears_errors_and_regression_is_caught() {
    let path = tmp("cycle");
    let mut db = CatDb::open(&path).unwrap();
    let lim = LessonLimits::default();
    let a = db
        .lesson_record_failure(
            "cargo:test",
            "linker `cc` not found at /tmp/a1/build:12",
            "running cargo test",
            T0,
            &lim,
        )
        .unwrap();
    let b = db
        .lesson_record_failure(
            "cargo:test",
            "linker `gcc` not found at /tmp/zz/build:99",
            "running cargo test",
            T0 + 60,
            &lim,
        )
        .unwrap();
    assert_eq!(a.signature, b.signature);
    assert_eq!(
        (b.occurrences, b.status.as_str(), b.known_fix.as_deref()),
        (2, "open", None)
    );
    let l = db
        .lesson_lookup("cargo:test", "linker `ld` not found at /x/y:1")
        .unwrap()
        .unwrap();
    assert_eq!(l.samples, 2);

    let l = db
        .lesson_record_fix(
            &a.signature,
            "install build-essential (gcc) first",
            "person",
            T0 + 120,
        )
        .unwrap();
    assert_eq!((l.status.as_str(), l.samples), ("learned", 2)); // evidence kept until proven
    let l = db.lesson_verify(&a.signature, T0 + 180).unwrap();
    assert_eq!((l.status.as_str(), l.samples), ("verified", 0)); // raw errors cleared once learned
    assert!(l.confidence > 0.6);
    let summary = l.summary.unwrap();
    assert!(
        summary.contains("build-essential") && summary.contains("2 time(s)"),
        "{summary}"
    );
    // The lesson routes as reference context for a question about the tool.
    let ctx = db
        .context("cargo test linker not found", 3, 4000, 2)
        .unwrap();
    assert!(serde_json::to_string(&ctx)
        .unwrap()
        .contains("build-essential"));

    // Same failure again after the fix: regression, trust halved, the old fix is returned.
    let r = db
        .lesson_record_failure(
            "cargo:test",
            "linker `cc` not found at /q:1",
            "",
            T0 + DAY,
            &lim,
        )
        .unwrap();
    assert!(r.regressed);
    assert_eq!(r.status, "regressed");
    assert!(r.known_fix.unwrap().contains("build-essential"));
    let l = db
        .lesson_record_fix(&a.signature, "set CC=clang", "agent", T0 + DAY + 10)
        .unwrap();
    assert_eq!(l.status, "learned");
    db.lesson_verify(&a.signature, T0 + DAY + 20).unwrap();
    // One passage per lesson: the old summary was replaced, not duplicated.
    let p = db.passages(Some("lessons"), 50, 0).unwrap();
    assert_eq!(p.len(), 1);
    assert_eq!(db.lessons_stats().unwrap().samples, 0);
}

#[test]
fn storm_stays_bounded() {
    let path = tmp("storm");
    let mut db = CatDb::open(&path).unwrap();
    let lim = LessonLimits {
        samples_per_lesson: 4,
        max_samples: 300,
        max_lessons: 100,
        settle_after_days: 30,
    };
    for i in 0..3000i64 {
        // 150 distinct shapes (word changes), values vary on every call.
        let err = format!(
            "timeout talking to shard{} after {}ms (attempt {})",
            ["a", "b", "c"][(i % 3) as usize],
            i,
            i
        );
        let tool = format!("db.query_{}", i % 50);
        db.lesson_record_failure(&tool, &err, "", T0 + i, &lim)
            .unwrap();
    }
    let st = db.lessons_stats().unwrap();
    assert!(st.lessons <= 100, "{st:?}");
    assert!(st.samples <= 300, "{st:?}");
}

#[test]
fn compaction_settles_old_lessons() {
    let path = tmp("compact");
    let mut db = CatDb::open(&path).unwrap();
    let lim = LessonLimits::default();
    let open = db
        .lesson_record_failure("http.get", "connection refused", "", T0, &lim)
        .unwrap();
    let fixed = db
        .lesson_record_failure("http.get", "certificate expired", "", T0, &lim)
        .unwrap();
    db.lesson_record_fix(&fixed.signature, "renew the certificate", "agent", T0 + 10)
        .unwrap();
    let fresh = db
        .lesson_record_failure("http.get", "too many redirects", "", T0 + 40 * DAY, &lim)
        .unwrap();
    let rep = db.lessons_compact(T0 + 40 * DAY, &lim).unwrap();
    assert_eq!(
        (rep.unresolved, rep.consolidated, rep.samples_deleted),
        (1, 1, 2)
    );
    assert_eq!(
        db.lesson_get(&open.signature).unwrap().unwrap().status,
        "unresolved"
    );
    assert_eq!(
        db.lesson_get(&fixed.signature).unwrap().unwrap().status,
        "learned"
    );
    assert_eq!(db.lesson_get(&fresh.signature).unwrap().unwrap().samples, 1);
    // A second pass changes nothing.
    let again = db.lessons_compact(T0 + 40 * DAY, &lim).unwrap();
    assert_eq!((again.unresolved, again.consolidated), (0, 0));
    // An unresolved failure that comes back is open again.
    let back = db
        .lesson_record_failure("http.get", "connection refused", "", T0 + 41 * DAY, &lim)
        .unwrap();
    assert_eq!(back.status, "open");
}

#[test]
fn secrets_never_reach_the_file_and_labels_are_checked() {
    let path = tmp("secrets");
    let mut db = CatDb::open(&path).unwrap();
    let lim = LessonLimits::default();
    let secret = "ghp_0123456789abcdefABCDEF0123456789abcd";
    let r = db
        .lesson_record_failure(
            "git.push",
            &format!("auth failed for https://bob:hunter2pass@git.example.org token {secret}"),
            &format!("password=hunter2pass using {secret}"),
            T0,
            &lim,
        )
        .unwrap();
    db.lesson_record_fix(
        &r.signature,
        &format!("use the new token {secret}"),
        "person",
        T0,
    )
    .unwrap();
    db.lesson_verify(&r.signature, T0).unwrap();
    drop(db);
    let raw = std::fs::read(&path).unwrap();
    let hay = String::from_utf8_lossy(&raw);
    assert!(
        !hay.contains(secret) && !hay.contains("hunter2pass"),
        "secret stored"
    );
    let mut db = CatDb::open(&path).unwrap();
    assert_eq!(
        db.lesson_record_failure("bad tool!", "x", "", T0, &lim)
            .unwrap_err(),
        CatDbError("bad_tool")
    );
    assert_eq!(
        db.lesson_verify("zz", T0).unwrap_err(),
        CatDbError("bad_signature")
    );
    assert_eq!(
        db.lessons_list(None, Some("weird"), 5).unwrap_err(),
        CatDbError("bad_status")
    );
    assert_eq!(
        db.lesson_record_fix(&"0".repeat(32), "x", "person", T0)
            .unwrap_err(),
        CatDbError("not_found")
    );
}

fn call(name: &str, args: Value) -> Value {
    json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": name, "arguments": args}})
}

fn body(r: &Value) -> Value {
    let t = r["result"]["content"][0]["text"].as_str().unwrap();
    serde_json::from_str(t).unwrap_or(Value::String(t.into()))
}

#[test]
fn mcp_write_tools_are_off_by_default_and_full_cycle_works_with_the_flag() {
    let path = tmp("mcp");
    let mut db = CatDb::open(&path).unwrap();
    let off = McpOptions::default();
    let list = handle(
        &mut db,
        &off,
        &json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}),
    )
    .unwrap();
    let names: Vec<&str> = list["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["lesson_lookup", "lessons_list", "catdb_context"]);
    let r = handle(
        &mut db,
        &off,
        &call(
            "lesson_record_failure",
            json!({"tool": "x", "error": "boom"}),
        ),
    )
    .unwrap();
    assert_eq!(r["result"]["isError"], true);
    assert_eq!(db.lessons_stats().unwrap().lessons, 0);

    let on = McpOptions {
        allow_write: true,
        ..Default::default()
    };
    let r = handle(
        &mut db,
        &on,
        &call(
            "lesson_record_failure",
            json!({"tool": "fs.read", "error": "EACCES on /etc/x", "context": "reading config"}),
        ),
    )
    .unwrap();
    let sig = body(&r)["signature"].as_str().unwrap().to_string();
    // The model cannot pick the fix source (it is always `agent`).
    let r = handle(
        &mut db,
        &on,
        &call(
            "lesson_record_fix",
            json!({"signature": sig, "fix": "read from the user config dir", "source": "person"}),
        ),
    )
    .unwrap();
    assert_eq!(body(&r), json!("unknown argument"));
    let r = handle(
        &mut db,
        &on,
        &call(
            "lesson_record_fix",
            json!({"signature": sig, "fix": "read from the user config dir"}),
        ),
    )
    .unwrap();
    assert_eq!(body(&r)["fix_source"], "agent");
    let r = handle(
        &mut db,
        &on,
        &call("lesson_verify", json!({"signature": sig})),
    )
    .unwrap();
    assert_eq!(
        (body(&r)["status"].clone(), body(&r)["samples"].clone()),
        (json!("verified"), json!(0))
    );
    let r = handle(
        &mut db,
        &off,
        &call(
            "lesson_lookup",
            json!({"tool": "fs.read", "error": "EACCES on /var/y"}),
        ),
    )
    .unwrap();
    assert_eq!(body(&r)["known"], true);
    assert_eq!(body(&r)["lesson"]["fix"], "read from the user config dir");
    let r = handle(
        &mut db,
        &off,
        &call("catdb_context", json!({"prompt": "EACCES reading config"})),
    )
    .unwrap();
    assert!(r["result"]["content"][0]["text"]
        .as_str()
        .unwrap()
        .contains("user config dir"));
    let r = handle(
        &mut db,
        &off,
        &json!({"jsonrpc": "2.0", "id": 9, "method": "nope"}),
    )
    .unwrap();
    assert_eq!(r["error"]["code"], -32601);
    assert!(handle(
        &mut db,
        &off,
        &json!({"jsonrpc": "2.0", "method": "notifications/initialized"})
    )
    .is_none());
}
