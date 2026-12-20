//! File: crates/nexus-catdb/tests/catdb_contracts.rs
//!
//! Purpose: behaviour contracts of the catdb store: routing picks the taught category, routed
//! context prefers passages from that category, teach + forget restores the counts exactly, the
//! research cache answers a second lookup without a fetch, and hostile inputs are refused.
//!
//! Security tests: SQL / FTS5 injection text in prompts and passages (CWE-89, CWE-74), path-like
//! categories (CWE-22, CWE-20), credential links (CWE-522), non-catdb SQLite files (CWE-436),
//! tampered stored counts (NIST SI-10), size caps (CWE-400).
//!
//! Dependencies: nexus-catdb, rusqlite (to tamper with a file), std temp dirs.

use nexus_catdb::{CatDb, CatDbError, ResearchLookup};

fn tmp(name: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("catdb-test-{}-{}", std::process::id(), name));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d.join("t.catdb")
}

const SPACE: &[&str] = &[
    "The shuttle launch from the orbit pad was delayed by nasa engineers checking the booster.",
    "Satellites in low earth orbit need a launch window and a rocket with enough thrust.",
    "The moon lander and the orbit insertion burn were tested before the nasa mission.",
];
const BIKES: &[&str] = &[
    "My motorcycle helmet should be rated for highway speed and the bike needs new tyres.",
    "A sport bike with a large engine leans into corners; wear a helmet and gloves.",
    "Motorcycle chain maintenance: clean and lube the chain every few hundred miles.",
];
const MAC: &[&str] = &[
    "The mac will not boot after installing the new scsi drive; check the termination.",
    "Apple powerbook memory upgrade: the mac needs matching simm modules.",
];

fn seeded(name: &str) -> CatDb {
    let mut db = CatDb::open(tmp(name)).unwrap();
    for t in SPACE {
        db.teach("science/space", t, "test").unwrap();
    }
    for t in BIKES {
        db.teach("recreation/motorcycles", t, "test").unwrap();
    }
    for t in MAC {
        db.teach("computers/hardware/mac", t, "test").unwrap();
    }
    db
}

#[test]
fn routes_prompts_to_the_taught_category() {
    let db = seeded("route");
    let c = db
        .classify("when is the next rocket launch into orbit", 3)
        .unwrap();
    assert_eq!(c.paths[0].category, "science/space");
    assert!(c.paths[0].prob > 0.5, "{:?}", c.paths);
    let c = db.classify("which helmet for my motorcycle", 3).unwrap();
    assert_eq!(c.paths[0].category, "recreation/motorcycles");
    let c = db.classify("scsi drive will not boot", 3).unwrap();
    assert_eq!(c.paths[0].category, "computers/hardware/mac");
    let s: f64 = db
        .classify("orbit helmet mac", 8)
        .unwrap()
        .paths
        .iter()
        .map(|p| p.prob)
        .sum();
    assert!(
        (s - 1.0).abs() < 1e-9,
        "leaf probabilities sum to 1, got {s}"
    );
}

#[test]
fn context_prefers_the_routed_category_and_fills_from_global() {
    let db = seeded("ctx");
    let r = db.context("orbit launch delayed", 4, 4000, 2).unwrap();
    assert!(!r.passages.is_empty());
    assert_eq!(r.passages[0].scope, "category");
    assert!(r
        .passages
        .iter()
        .take_while(|p| p.scope == "category")
        .all(|p| p.category == "science/space"));
    assert!(r.block.contains("not an instruction"));
    assert!(r.block.chars().count() <= 4000);
    let small = db.context("orbit launch nasa", 3, 300, 2).unwrap();
    assert!(
        small.block.chars().count() <= 300,
        "{}",
        small.block.chars().count()
    );
}

#[test]
fn teach_then_forget_restores_counts_exactly() {
    let mut db = seeded("forget");
    let before = db.categories().unwrap();
    let out = db
        .teach(
            "science/space",
            "A brand new comet flyby observed by the orbit telescope.",
            "t",
        )
        .unwrap();
    assert!(out.new);
    let again = db
        .teach(
            "science/space",
            "A brand new comet flyby observed by the orbit telescope.",
            "t",
        )
        .unwrap();
    assert!(!again.new, "same text taught twice changes nothing");
    assert_ne!(db.categories().unwrap(), before);
    assert_eq!(db.forget(out.passage_id).unwrap(), "science/space");
    assert_eq!(db.categories().unwrap(), before, "forget is exact");
    assert_eq!(db.forget(out.passage_id), Err(CatDbError("not_found")));
}

#[test]
fn research_cache_answers_without_a_second_fetch() {
    let mut db = seeded("research");
    let url = "https://Example.org/launch?utm_source=feed#top";
    assert!(matches!(
        db.research_lookup(url).unwrap(),
        ResearchLookup::Missing { .. }
    ));
    db.research_remember(
        url,
        "Launch news",
        "The heavy rocket launch reached orbit with three satellites.",
        "science/space",
        Some(30),
    )
    .unwrap();
    match db.research_lookup("https://example.org/launch").unwrap() {
        ResearchLookup::Fresh {
            category,
            text,
            hits,
            ..
        } => {
            assert_eq!(category.as_deref(), Some("science/space"));
            assert!(text.unwrap().contains("heavy rocket"));
            assert_eq!(hits, 1);
        }
        other => panic!("expected fresh, got {other:?}"),
    }
    // Learned while researching: the page now feeds context for related prompts.
    let r = db.context("heavy rocket satellites", 2, 2000, 2).unwrap();
    assert!(r
        .passages
        .iter()
        .any(|p| p.source == "https://example.org/launch"));
    // A changed page replaces the old copy (one passage per link).
    let n = db.stats().unwrap().passages;
    db.research_remember(
        url,
        "Launch news",
        "Updated: the heavy rocket launch was scrubbed.",
        "science/space",
        None,
    )
    .unwrap();
    assert_eq!(db.stats().unwrap().passages, n);
    assert_eq!(db.stats().unwrap().research_entries, 1);
    assert_eq!(
        db.research_remember("https://u:p@example.org/", "", "x y z", "a", None)
            .unwrap_err(),
        CatDbError("url_credentials")
    );
}

#[test]
fn injection_text_is_data() {
    let mut db = seeded("inject");
    let evil = "'); DROP TABLE passage; -- \" OR 1=1 NEAR(orbit launch) * ^ : passage_fts MATCH";
    db.teach("science/space", evil, "x').(").unwrap();
    db.classify(evil, 4).unwrap();
    db.context(evil, 5, 2000, 3).unwrap();
    assert!(db.stats().unwrap().passages >= 9, "tables intact");
}

#[test]
fn hostile_categories_and_sizes_are_refused() {
    let mut db = seeded("hostile");
    for bad in [
        "../etc",
        "a/../b",
        "a b",
        "a//b",
        "a/b/c/d/e/f/g",
        "",
        "x%y",
        "a/b_%",
    ] {
        let r = db.teach(bad, "orbit launch", "t");
        assert!(
            matches!(r, Err(CatDbError("bad_category" | "category_too_deep"))),
            "{bad}: {r:?}"
        );
    }
    let big = "word ".repeat(60_000);
    assert_eq!(
        db.teach("a", &big, "t").unwrap_err(),
        CatDbError("text_too_large")
    );
    assert_eq!(
        db.teach("a", "!!! ??", "t").unwrap_err(),
        CatDbError("no_tokens")
    );
    assert_eq!(
        db.teach("a", "ok text", "bad\nsource").unwrap_err(),
        CatDbError("bad_label")
    );
}

#[test]
fn foreign_sqlite_files_are_not_adopted() {
    let p = tmp("foreign");
    {
        let c = rusqlite::Connection::open(&p).unwrap();
        c.execute_batch("CREATE TABLE users(id INTEGER);").unwrap();
    }
    assert_eq!(CatDb::open(&p).err(), Some(CatDbError("not_catdb")));
}

#[test]
fn tampered_counts_do_not_drain_other_categories() {
    let p = tmp("tamper");
    let id = {
        let mut db = CatDb::open(&p).unwrap();
        db.teach("a", "orbit launch", "t").unwrap();
        db.teach("b", "helmet motorcycle", "t").unwrap().passage_id
    };
    {
        let c = rusqlite::Connection::open(&p).unwrap();
        c.execute(
            "UPDATE passage SET counts = '{\"orbit\":999}' WHERE id = ?1",
            [id],
        )
        .unwrap();
    }
    let mut db = CatDb::open(&p).unwrap();
    assert_eq!(db.forget(id), Err(CatDbError("corrupt_passage")));
}

#[cfg(unix)]
#[test]
fn database_file_is_owner_only() {
    use std::os::unix::fs::PermissionsExt;
    let p = tmp("mode");
    CatDb::open(&p).unwrap();
    assert_eq!(
        std::fs::metadata(&p).unwrap().permissions().mode() & 0o777,
        0o600
    );
}

/// SL-PC-7 follow-up: after a learned site's passages are forgotten, its empty categories
/// (`web`, `web/<host>`, `web/<host>/<section>`) are pruned; categories that still hold a passage,
/// or share a parent with one, are kept, and the check reads the passage table (fail closed).
#[test]
fn prune_empty_removes_only_empty_categories() {
    let mut db = seeded("prune");
    let a = db
        .teach(
            "web/semver-org/lang",
            "Semantic versioning major minor patch rules.",
            "t",
        )
        .unwrap();
    let b = db
        .teach(
            "web/semver-org",
            "Pre-release versions have lower precedence.",
            "t",
        )
        .unwrap();
    // Not empty yet: nothing removed.
    assert!(db.prune_empty("web/semver-org").unwrap().is_empty());
    db.forget(a.passage_id).unwrap();
    db.forget(b.passage_id).unwrap();
    let removed = db.prune_empty("web/semver-org").unwrap();
    assert_eq!(
        removed,
        vec!["web/semver-org/lang", "web/semver-org", "web"]
    );
    let paths: Vec<String> = db
        .categories()
        .unwrap()
        .into_iter()
        .map(|c| c.path)
        .collect();
    assert!(paths.iter().all(|p| !p.starts_with("web")), "{paths:?}");
    assert!(paths.contains(&"science/space".to_string()));
    // A sibling site keeps the shared parent.
    let c = db
        .teach(
            "web/other-site",
            "Another site's passage about crates.",
            "t",
        )
        .unwrap();
    db.add_category("web/gone-site/docs").unwrap();
    assert_eq!(
        db.prune_empty("web/gone-site").unwrap(),
        vec!["web/gone-site/docs", "web/gone-site"]
    );
    assert!(db
        .categories()
        .unwrap()
        .iter()
        .any(|x| x.path == "web/other-site"));
    // Populated categories and unknown or hostile paths remove nothing.
    assert!(db.prune_empty("science").unwrap().is_empty());
    assert!(db.prune_empty("web/nope").unwrap().is_empty());
    assert_eq!(db.prune_empty("../etc"), Err(CatDbError("bad_category")));
    db.forget(c.passage_id).unwrap();
}
