//! File: crates/nexus-catdb/tests/insights.rs
//!
//! Purpose: contracts of LRN-6 (lesson families + digest) and LRN-11 (routing explanations, time travel over the
//! operation log, read-only SQL views).
//!
//! Security tests: views refuse writes (SQLite views without triggers are read-only, NIST AC-6); the operation log
//! never holds passage text (CWE-200); explain applies the prompt caps (CWE-400).
//!
//! Dependencies: nexus-catdb, rusqlite (raw file inspection) (workspace pins).

use nexus_catdb::lessons::LessonLimits;
use nexus_catdb::{CatDb, CatDbError};

const T0: i64 = 1_765_238_400;

fn tmp(name: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("catdb-insights-{}-{}", std::process::id(), name));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d.join("t.catdb")
}

#[test]
fn families_merge_shapes_with_one_fix_and_aliases_keep_counting() {
    let mut db = CatDb::open(tmp("family")).unwrap();
    let lim = LessonLimits::default();
    let a = db
        .lesson_record_failure(
            "pip:install",
            "no matching distribution for torch==2.5.1",
            "",
            T0,
            &lim,
        )
        .unwrap();
    db.lesson_record_failure(
        "pip:install",
        "no matching distribution for torch==2.6.0",
        "",
        T0 + 1,
        &lim,
    )
    .unwrap();
    let b = db
        .lesson_record_failure(
            "pip:install",
            "could not build wheels: exit 1",
            "",
            T0 + 2,
            &lim,
        )
        .unwrap();
    assert_ne!(a.signature, b.signature);
    for s in [&a.signature, &b.signature] {
        db.lesson_record_fix(
            s,
            "use python 3.12 (3.14 has no wheels yet)",
            "person",
            T0 + 3,
        )
        .unwrap();
        db.lesson_verify(s, T0 + 4).unwrap();
    }
    let rep = db.lessons_merge_families(T0 + 5).unwrap();
    assert_eq!((rep.families, rep.lessons_merged), (1, 1));
    let all = db.lessons_list(Some("pip:install"), None, 10).unwrap();
    assert_eq!(all.len(), 1);
    let head = &all[0];
    assert_eq!(head.occurrences, 3);
    assert!(
        head.summary.as_deref().unwrap().contains("Also covers"),
        "{:?}",
        head.summary
    );
    let ps = db.passages(Some("lessons"), 10, 0).unwrap();
    assert_eq!(ps.len(), 1, "{ps:?}");
    // The merged shape still finds the family, and a new failure of it counts on the head (a regression).
    let l = db
        .lesson_lookup("pip:install", "could not build wheels: exit 7")
        .unwrap()
        .unwrap();
    assert_eq!(l.signature, head.signature);
    let r = db
        .lesson_record_failure(
            "pip:install",
            "could not build wheels: exit 9",
            "",
            T0 + 6,
            &lim,
        )
        .unwrap();
    assert_eq!(
        (r.signature.as_str(), r.regressed, r.occurrences),
        (head.signature.as_str(), true, 4)
    );
    // A second merge pass finds nothing new.
    assert_eq!(db.lessons_merge_families(T0 + 7).unwrap().families, 0);

    let d = db.lessons_digest(T0, 5).unwrap();
    assert_eq!((d.lessons_active, d.failures_in_active, d.open), (1, 4, 1));
    assert_eq!(d.regressed.len(), 1);
}

#[test]
fn explain_names_the_deciding_words_and_matches_classify() {
    let mut db = CatDb::open(tmp("explain")).unwrap();
    for (c, t) in [
        (
            "science/space",
            "rocket launch orbit satellite nasa booster",
        ),
        ("science/space", "telescope galaxy orbit planets nebula"),
        ("vehicles/bikes", "motorcycle helmet tyres chain engine"),
        ("vehicles/bikes", "bike engine helmet gloves corners"),
    ] {
        db.teach(c, t, "test").unwrap();
    }
    let e = db
        .explain("which rocket reaches orbit with a booster")
        .unwrap();
    assert_eq!(e.path, "science/space");
    assert_eq!(
        e.path,
        db.classify("which rocket reaches orbit with a booster", 1)
            .unwrap()
            .paths[0]
            .category
    );
    let top = &e.levels[0];
    assert_eq!(
        (top.chosen.as_str(), top.runner_up.as_deref()),
        ("science", Some("vehicles"))
    );
    assert!(top.gap > 0.0);
    assert!(top.top_tokens.iter().any(|t| t.token == "orbit"), "{top:?}");
    assert!(e.unknown_tokens.contains(&"reaches".to_string()));
    assert_eq!(db.explain("  ").unwrap_err(), CatDbError("empty_text"));
    assert_eq!(
        db.explain(&"x".repeat(70_000)).unwrap_err(),
        CatDbError("text_too_large")
    );
}

#[test]
fn time_travel_and_read_only_views() {
    let path = tmp("travel");
    let mut db = CatDb::open(&path).unwrap();
    let secret_text = "unique passage text zebra quokka";
    let a = db.teach("animals/rare", secret_text, "test").unwrap();
    db.teach("animals/rare", "pangolin aardvark okapi", "test")
        .unwrap();
    db.forget(a.passage_id).unwrap();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let k = db.knowledge_at(now + 5).unwrap();
    assert_eq!(k.categories.get("animals/rare").map(|x| x.0), Some(1));
    let past = db.knowledge_at(0).unwrap();
    assert!(past.categories.is_empty());
    assert_eq!((past.taught_since, past.forgotten_since), (2, 1));

    let views = db.install_views().unwrap();
    assert_eq!(db.install_views().unwrap(), views); // idempotent
    db.lesson_record_failure("x:y", "boom", "", T0, &LessonLimits::default())
        .unwrap();
    drop(db);
    let con = rusqlite::Connection::open(&path).unwrap();
    let n: i64 = con
        .query_row(
            "SELECT lessons FROM v_lessons_by_tool WHERE tool = 'x:y'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(n, 1);
    let cats: i64 = con
        .query_row("SELECT COUNT(*) FROM v_categories", [], |r| r.get(0))
        .unwrap();
    assert!(cats >= 2);
    assert!(con
        .execute("INSERT INTO v_top_failures(signature) VALUES ('x')", [])
        .is_err());
    // SECURITY: the operation log keeps digests and counts, never the text (CWE-200).
    let logged: i64 = con
        .query_row(
            "SELECT COUNT(*) FROM op_log WHERE category LIKE '%zebra%' OR sha256 LIKE '%zebra%'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(logged, 0);
}
