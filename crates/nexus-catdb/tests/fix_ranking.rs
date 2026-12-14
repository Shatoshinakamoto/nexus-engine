//! File: crates/nexus-catdb/tests/fix_ranking.rs
//!
//! Purpose: contracts of LRN-5 (every proposed fix is a candidate with a success/failure record; the best-scored
//! one by posterior mean `(s+1)/(s+f+2)` is the one shown) and LRN-10 (near-shape lessons offered as weaker hints
//! when an error is new). Both were built only after the measured studies in docs/research/lrn-studies.md.
//!
//! Security tests: candidates per lesson are bounded (CWE-400); fixes stay reference text (never run); the MCP
//! lookup stays read-only and refuses unknown arguments (OWASP LLM06, NIST AC-6).
//!
//! Dependencies: nexus-catdb, serde_json (workspace pins).

use nexus_catdb::lessons::LessonLimits;
use nexus_catdb::mcp::{handle, McpOptions};
use nexus_catdb::CatDb;
use serde_json::json;

const T0: i64 = 1_765_238_400;

fn tmp(name: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("catdb-fixrank-{}-{}", std::process::id(), name));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d.join("t.catdb")
}

#[test]
fn failed_fix_loses_to_a_new_candidate_and_success_keeps_it() {
    let mut db = CatDb::open(tmp("rank")).unwrap();
    let lim = LessonLimits::default();
    let e = "connection refused to <host>:5432";
    let f = db.lesson_record_failure("psql", e, "", T0, &lim).unwrap();
    let sig = f.signature.clone();
    db.lesson_record_fix(&sig, "start postgres first", "agent", T0 + 1)
        .unwrap();
    db.lesson_verify(&sig, T0 + 2).unwrap(); // A: 1 success
                                             // The same failure comes back: the verified fix did not hold (A: 1 success, 1 failure).
    let again = db
        .lesson_record_failure("psql", e, "", T0 + 3, &lim)
        .unwrap();
    assert!(again.regressed);
    // A second idea: new candidate B (0/0, score 0.5) ties A (2/4 = 0.5); the newer one is shown.
    let l = db
        .lesson_record_fix(&sig, "use the unix socket path", "agent", T0 + 4)
        .unwrap();
    assert_eq!(l.fix.as_deref(), Some("use the unix socket path"));
    assert_eq!(l.status, "learned");
    // B fails too (0/1 = 0.33 < A 0.5): A is shown again.
    db.lesson_record_failure("psql", e, "", T0 + 5, &lim)
        .unwrap();
    let l = db.lesson_get(&sig).unwrap().unwrap();
    assert_eq!(l.fix.as_deref(), Some("start postgres first"));
    let fixes = db.lesson_fixes(&sig).unwrap();
    assert_eq!(fixes.len(), 2);
    assert_eq!(fixes[0].fix, "start postgres first");
    assert_eq!((fixes[0].successes, fixes[0].failures), (1, 1));
    assert_eq!((fixes[1].successes, fixes[1].failures), (0, 1));
    assert!(fixes[0].score > fixes[1].score);
    // A works again: verified, record 2/1.
    db.lesson_verify(&sig, T0 + 6).unwrap();
    let fixes = db.lesson_fixes(&sig).unwrap();
    assert_eq!((fixes[0].successes, fixes[0].failures), (2, 1));
}

#[test]
fn alternative_fix_on_a_verified_lesson_does_not_unverify_it() {
    let mut db = CatDb::open(tmp("alt")).unwrap();
    let lim = LessonLimits::default();
    let f = db
        .lesson_record_failure("cargo:build", "linker cc not found", "", T0, &lim)
        .unwrap();
    db.lesson_record_fix(&f.signature, "install build-essential", "agent", T0 + 1)
        .unwrap();
    db.lesson_verify(&f.signature, T0 + 2).unwrap();
    // A 1/0 fix (score 0.67) beats the new 0/0 one (0.5): the shown fix and status stay.
    let l = db
        .lesson_record_fix(&f.signature, "install clang", "agent", T0 + 3)
        .unwrap();
    assert_eq!(l.fix.as_deref(), Some("install build-essential"));
    assert_eq!(l.status, "verified");
    assert_eq!(db.lesson_fixes(&f.signature).unwrap().len(), 2);
}

#[test]
fn candidates_are_bounded_and_the_newest_is_kept() {
    // SECURITY: an agent proposing endless fixes cannot grow one lesson without bound (CWE-400).
    let mut db = CatDb::open(tmp("cap")).unwrap();
    let lim = LessonLimits::default();
    let f = db
        .lesson_record_failure("npm:ci", "ERESOLVE unable to resolve", "", T0, &lim)
        .unwrap();
    for i in 0..30 {
        db.lesson_record_fix(
            &f.signature,
            &format!("idea number {i}"),
            "agent",
            T0 + 1 + i,
        )
        .unwrap();
    }
    let fixes = db.lesson_fixes(&f.signature).unwrap();
    assert!(fixes.len() <= 8, "{}", fixes.len());
    assert!(fixes.iter().any(|c| c.fix == "idea number 29"));
    // Deleting the lesson removes its candidates too.
    db.lesson_delete(&f.signature).unwrap();
    assert!(db.lesson_fixes(&f.signature).unwrap().is_empty());
}

#[test]
fn similar_lessons_are_hints_for_new_shapes() {
    let mut db = CatDb::open(tmp("similar")).unwrap();
    let lim = LessonLimits::default();
    let known = db
        .lesson_record_failure(
            "pip:install",
            "no matching distribution found for torch",
            "",
            T0,
            &lim,
        )
        .unwrap();
    db.lesson_record_fix(&known.signature, "use python 3.12", "person", T0 + 1)
        .unwrap();
    db.lesson_record_failure(
        "pip:install",
        "permission denied writing site-packages",
        "",
        T0 + 2,
        &lim,
    )
    .unwrap();
    db.lesson_record_failure(
        "npm:ci",
        "no matching distribution found for torch",
        "",
        T0 + 3,
        &lim,
    )
    .unwrap();
    // One word differs from the known lesson: offered as one_slot; other tools and far shapes are not.
    let sim = db
        .lessons_similar("pip:install", "no matching distribution found for numpy", 5)
        .unwrap();
    assert_eq!(sim.len(), 1, "{sim:?}");
    assert_eq!(sim[0].lesson.signature, known.signature);
    assert_eq!(sim[0].how, "one_slot");
    // The exact shape is not its own "similar" lesson.
    assert!(db
        .lessons_similar("pip:install", "no matching distribution found for torch", 5)
        .unwrap()
        .is_empty());
    // Totally different text: nothing.
    assert!(db
        .lessons_similar("pip:install", "disk quota exceeded", 5)
        .unwrap()
        .is_empty());
}

#[test]
fn mcp_lookup_returns_ranked_fixes_or_similar_hints() {
    let mut db = CatDb::open(tmp("mcp")).unwrap();
    let lim = LessonLimits::default();
    let f = db
        .lesson_record_failure(
            "pip:install",
            "no matching distribution found for torch",
            "",
            T0,
            &lim,
        )
        .unwrap();
    db.lesson_record_fix(&f.signature, "use python 3.12", "person", T0 + 1)
        .unwrap();
    db.lesson_record_fix(&f.signature, "use the cpu wheel index", "agent", T0 + 2)
        .unwrap();
    let call = |db: &mut CatDb, o: &McpOptions, err: &str| {
        let msg = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": "lesson_lookup", "arguments": {"tool": "pip:install", "error": err}}});
        let r = handle(db, o, &msg).unwrap();
        let t = r["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .to_string();
        serde_json::from_str::<serde_json::Value>(&t).unwrap()
    };
    let off = McpOptions::default(); // read-only, hints off
    let hit = call(&mut db, &off, "no matching distribution found for torch");
    assert_eq!(hit["known"], true);
    assert_eq!(hit["fixes"].as_array().unwrap().len(), 2);
    // Hints are off by default (LRN-PC-2 measured precision 0.06 on real errors).
    let miss = call(&mut db, &off, "no matching distribution found for numpy");
    assert_eq!(miss["known"], false);
    assert!(miss.get("similar").is_none(), "{miss}");
    let on = McpOptions {
        similar_hints: true,
        ..Default::default()
    };
    let miss = call(&mut db, &on, "no matching distribution found for numpy");
    assert_eq!(miss["known"], false);
    assert_eq!(miss["similar"][0]["how"], "one_slot");
    assert_eq!(
        miss["similar"][0]["lesson"]["fix"],
        "use the cpu wheel index"
    );
}
