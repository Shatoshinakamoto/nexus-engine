//! File: crates/nexus-catdb/tests/stale_passage_numbers.rs
//!
//! Purpose: a passage number that was noted earlier never removes, or shows, another document. Lessons, votes,
//! imported sessions and remembered links each keep the number of the passage they taught. A person can forget that
//! passage by hand, and a passage with the same text can belong to somebody else, so the number alone proves nothing.
//!
//! What is held here:
//! - the number of a forgotten passage is never given to a later one;
//! - in a file where a noted number already points at another document (an older version gave numbers again), that
//!   document stays: every caller also compares where the passage came from.
//!
//! Security tests: CWE-639 (a stored key that points at somebody else's record), CWE-672 (use of a number after its
//! passage is gone), NIST SI-10.
//!
//! Dependencies: nexus-catdb, rusqlite (to write the noted number of an older file), serde_json (workspace pins).

use nexus_catdb::lessons::LessonLimits;
use nexus_catdb::transcripts::Source;
use nexus_catdb::{CatDb, ResearchLookup};
use rusqlite::{params, Connection};
use serde_json::json;
use std::path::{Path, PathBuf};

const T0: i64 = 1_797_000_000;
const NOTE: &str = "the blue plum is a person's own note";

/// A fresh database file for one test.
fn tmp(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("catdb-numbers-{}-{}", std::process::id(), name));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d.join("t.catdb")
}

/// The sources of every passage, sorted.
fn sources(db: &CatDb) -> Vec<String> {
    let mut v: Vec<String> = db
        .passages(None, 100, 0)
        .unwrap()
        .into_iter()
        .map(|p| p.source)
        .collect();
    v.sort();
    v
}

/// Whether the person's note is still there with its text.
fn has_note(db: &CatDb, id: i64) -> bool {
    db.passage_text(id).is_ok_and(|(_, _, t)| t == NOTE)
}

/// Writes one statement into the closed file, as an older version would have left it.
fn older_file(path: &Path, sql: &str, id: i64) {
    let con = Connection::open(path).unwrap();
    assert!(con.execute(sql, params![id]).unwrap() >= 1, "{sql}");
}

#[test]
fn the_number_of_a_forgotten_passage_is_not_given_again() {
    let path = tmp("numbers");
    let mut db = CatDb::open(&path).unwrap();
    let a = db.teach("a/b", "first text about rivers", "one").unwrap();
    let b = db.teach("a/b", "second text about hills", "two").unwrap();
    db.forget(b.passage_id).unwrap();
    let c = db.teach("a/b", "third text about lakes", "three").unwrap();
    assert!(
        c.passage_id > b.passage_id,
        "{} {}",
        c.passage_id,
        b.passage_id
    );
    // Also after everything is forgotten, and after the file is opened again.
    db.forget(a.passage_id).unwrap();
    db.forget(c.passage_id).unwrap();
    drop(db);
    let mut db = CatDb::open(&path).unwrap();
    let d = db.teach("a/b", "fourth text about seas", "four").unwrap();
    assert!(
        d.passage_id > c.passage_id,
        "{} {}",
        d.passage_id,
        c.passage_id
    );
}

#[test]
fn a_lesson_never_removes_another_document() {
    let path = tmp("lesson");
    let lim = LessonLimits::default();
    let e = "connection refused to <host>:5432";
    let mut db = CatDb::open(&path).unwrap();
    let sig = db
        .lesson_record_failure("psql", e, "", T0, &lim)
        .unwrap()
        .signature;
    db.lesson_record_fix(&sig, "start postgres first", "agent", T0 + 1)
        .unwrap();
    db.lesson_verify(&sig, T0 + 2).unwrap();
    // The person forgets the lesson's passage by hand and writes a note of their own.
    let own = db
        .passages(None, 10, 0)
        .unwrap()
        .into_iter()
        .find(|p| p.source == format!("lesson:{sig}"))
        .unwrap();
    db.forget(own.id).unwrap();
    let note = db.teach("things/fruit", NOTE, "chat").unwrap().passage_id;
    drop(db);
    older_file(&path, "UPDATE lesson SET passage_id = ?1", note);
    let mut db = CatDb::open(&path).unwrap();
    // A new failure, a new proof, and deleting the lesson: each of them replaces or removes the lesson's passage.
    db.lesson_record_failure("psql", e, "", T0 + 3, &lim)
        .unwrap();
    db.lesson_verify(&sig, T0 + 4).unwrap();
    assert!(has_note(&db, note), "the person's note is gone");
    drop(db);
    older_file(&path, "UPDATE lesson SET passage_id = ?1", note);
    let mut db = CatDb::open(&path).unwrap();
    db.lesson_delete(&sig).unwrap();
    assert!(has_note(&db, note), "the person's note is gone");
}

#[test]
fn a_vote_never_removes_another_document() {
    let path = tmp("vote");
    let mut db = CatDb::open(&path).unwrap();
    db.teach("rust/errors", "borrow checker lifetime trait", "book")
        .unwrap();
    // The person taught this very text before voting, so the vote found it and taught nothing new.
    let note = db.teach("things/fruit", NOTE, "chat").unwrap().passage_id;
    let v = db.feedback(NOTE, true, Some("things/fruit"), T0).unwrap();
    assert_eq!(v.passage_id, Some(note));
    assert!(db.feedback_undo(v.id).unwrap());
    assert!(has_note(&db, note), "the person's note is gone");
    // Moving the vote to another category takes only the vote's own copy away.
    db.feedback(NOTE, true, Some("things/fruit"), T0 + 1)
        .unwrap();
    let moved = db
        .feedback(NOTE, true, Some("rust/errors"), T0 + 2)
        .unwrap();
    assert!(moved.forgotten.is_empty(), "{moved:?}");
    assert!(has_note(&db, note), "the person's note is gone");
    // The copy that a vote did teach still goes with it.
    assert!(sources(&db).contains(&"feedback".to_string()));
    assert!(db.feedback_undo(moved.id).unwrap());
    assert!(!sources(&db).contains(&"feedback".to_string()));
}

#[test]
fn an_imported_session_never_removes_another_document() {
    let path = tmp("session");
    let root = path.parent().unwrap().join("logs");
    std::fs::create_dir_all(root.join("p")).unwrap();
    let rows = |n: usize| -> String {
        (0..n)
            .map(|i| {
                let row = json!({"type": "user", "sessionId": "s1", "cwd": "/w/board",
                    "message": {"role": "user", "content": format!("question number {i} about the counter")}});
                format!("{row}\n")
            })
            .collect()
    };
    std::fs::write(root.join("p/s.jsonl"), rows(1)).unwrap();
    let mut db = CatDb::open(&path).unwrap();
    db.transcripts_enable(Source::ClaudeCode, true).unwrap();
    let r = db
        .transcripts_import(Source::ClaudeCode, Some(&root), false, T0)
        .unwrap();
    assert_eq!((r.sessions_imported, r.passages), (1, 1));
    let note = db.teach("things/fruit", NOTE, "chat").unwrap().passage_id;
    drop(db);
    let sql = "UPDATE transcript_import SET passages = '[' || ?1 || ']'";
    older_file(&path, sql, note);
    // The session grew, so its old passages are replaced.
    std::fs::write(root.join("p/s.jsonl"), rows(2)).unwrap();
    let mut db = CatDb::open(&path).unwrap();
    let r = db
        .transcripts_import(Source::ClaudeCode, Some(&root), false, T0 + 1)
        .unwrap();
    assert_eq!(r.sessions_imported, 1);
    assert!(has_note(&db, note), "the person's note is gone");
    drop(db);
    older_file(&path, sql, note);
    let mut db = CatDb::open(&path).unwrap();
    // Only what really went away is counted.
    assert_eq!(db.transcripts_forget(Source::ClaudeCode).unwrap(), 0);
    assert!(has_note(&db, note), "the person's note is gone");
}

#[test]
fn a_changed_link_never_removes_another_document() {
    let path = tmp("link");
    let url = "https://docs.example.com/plum";
    let mut db = CatDb::open(&path).unwrap();
    // The person taught the text first; the page holds the same text, so both share one passage.
    let note = db.teach("things/fruit", NOTE, "chat").unwrap().passage_id;
    let page = db
        .research_remember(url, "Plum", NOTE, "things/fruit", None)
        .unwrap();
    assert_eq!(page.passage_id, note);
    let now = db
        .research_remember(
            url,
            "Plum",
            "the page changed its mind",
            "things/fruit",
            None,
        )
        .unwrap();
    assert!(has_note(&db, note), "the person's note is gone");
    // The page's own old copy still goes when the page changes again.
    db.research_remember(url, "Plum", "and changed again", "things/fruit", None)
        .unwrap();
    assert!(db.passage_text(now.passage_id).is_err());
    match db.research_lookup(url).unwrap() {
        ResearchLookup::Fresh { text, .. } => {
            assert_eq!(text.as_deref(), Some("and changed again"))
        }
        other => panic!("{other:?}"),
    }
}
