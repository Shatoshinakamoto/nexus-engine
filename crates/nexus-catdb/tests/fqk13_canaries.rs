//! File: crates/nexus-catdb/tests/fqk13_canaries.rs
//!
//! Purpose: FQK-13 for the agent memory (NTI-58) and the lessons (LRN-1): stores the made-up secrets of the
//! coordinator's tests in both and reads the raw database files. It changes no behaviour of the scrubber.
//! Inputs: `claude-rust/core/src/canaries.rs`, a fixed seed. Outputs: a database below the temp folder, removed at the
//! end.
//! Trust boundary: text from agents and tools on its way into SQLite.
//! Security: CWE-312 / CWE-532 (secrets at rest).
//! Dependencies: nexus-catdb only.

#[allow(dead_code)]
#[path = "../../../claude-rust/core/src/canaries.rs"]
mod canaries;

use nexus_catdb::lessons::LessonLimits;
use nexus_catdb::CatDb;

/// What `lessons::scrub` misses in this set (2026-12-26): tokens behind an escaped line break, `%3D` or `_`, Docker Hub
/// tokens, the German word, and passwords that do not follow `name=` or `name: `.
const KNOWN_GAPS: [&str; 8] = [
    r"\n",
    "%3D",
    "MY_",
    "dckr_pat_",
    "Passwort: ",
    "Passwort ist ",
    "password is ",
    "-u admin:",
];

#[test]
fn made_up_secrets_do_not_reach_the_database_file() {
    let dir = std::env::temp_dir().join(format!("catdb-fqk13-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let mut db = CatDb::open(dir.join("t.catdb")).unwrap();
    let limits = LessonLimits::default();
    let all = canaries::secrets(13);
    for (i, c) in all.iter().enumerate() {
        let now = i as i64;
        db.memory_remember(&format!("note{i} {}", c.text), &[], None, None, now)
            .unwrap();
        db.lesson_record_failure("cargo:test", &c.text, &c.text, now, &limits)
            .unwrap();
    }
    drop(db);
    let mut raw = String::new();
    for file in std::fs::read_dir(&dir).unwrap() {
        let bytes = std::fs::read(file.unwrap().path()).unwrap();
        raw.push_str(&String::from_utf8_lossy(&bytes));
    }
    assert!(raw.contains(&format!("note{} ", all.len() - 1)));
    let mut missed: Vec<&str> = all
        .iter()
        .filter(|c| raw.contains(&c.secret))
        .map(|c| c.text.as_str())
        .collect();
    // Each known gap is a real one, so the list shrinks when the scrubber learns a form.
    for gap in KNOWN_GAPS {
        let before = missed.len();
        missed.retain(|t| !t.contains(gap));
        assert!(
            missed.len() < before,
            "{gap} is no gap in this set any more"
        );
    }
    assert!(missed.is_empty(), "{missed:#?}");
    std::fs::remove_dir_all(&dir).unwrap();
}
