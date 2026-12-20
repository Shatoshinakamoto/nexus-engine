//! NTI-12: the pinned agency-agents roster imports completely and routes tasks to roles.
//!
//! Purpose
//!     End-to-end check of `nexus_catdb::roles` against the REAL vendored roster in `third_party/agency-agents/`
//!     (pinned by `third_party/agency-agents.UPSTREAM.json`, synced by `scripts/vendor/agency_agents_sync.py`):
//!     - the plan's import gate: 100% of the upstream agent files import, with no errors;
//!     - every profile is text only: tool requests stay informational and the reference wrapper says the persona
//!       cannot grant tools or change approvals;
//!     - the routing measurement on the 50-task labelled set (`tests/fixtures/nti12_role_tasks.jsonl`, written
//!       before any routing result). The plan's gate is >= 80% top-1 division picks; the shipped picker
//!       measured 64% (see docs/features/agent-roster.md), so this test only guards against REGRESSION with a
//!       floor below the measured value. It never claims the 80% gate.
//! Trust boundaries
//!     The roster is third-party text (MIT). It is read as data only; nothing in it is executed.
//! Security
//!     OWASP LLM01: the injection-phrase scan must flag the one known profile that tells the model to override
//!     instructions, and the persona wrapper must carry the "reference text only" label for every profile.

use std::path::PathBuf;

use nexus_catdb::roles::{self, PickMode};
use nexus_catdb::CatDb;

/// Root of the vendored roster, relative to this crate.
fn roster_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../third_party/agency-agents")
}

/// A fresh scratch folder per test (process id keeps parallel runs apart).
fn scratch(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("nti12-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

#[test]
fn every_pinned_agent_file_imports() {
    let r = roles::import_dir(&roster_root(), "msitarzewski/agency-agents@dca2ec4").unwrap();
    // Plan gate (NTI-12): 100% of the upstream agent files import.
    assert!(r.errors.is_empty(), "import errors: {:?}", r.errors);
    assert_eq!(r.files_seen, r.profiles.len());
    assert_eq!(
        r.profiles.len(),
        283,
        "the pinned commit has 283 agent files"
    );
    assert_eq!(r.divisions.len(), 18, "divisions.json lists 18 divisions");
    // Slugs are unique, so every profile gets its own category.
    let mut cats: Vec<String> = r.profiles.iter().map(roles::role_category).collect();
    cats.sort();
    cats.dedup();
    assert_eq!(cats.len(), 283);
    for p in &r.profiles {
        // SECURITY: the persona is labelled reference text and never widens tools or approvals (OWASP LLM01).
        let wrapped = roles::wrap_persona(p);
        assert!(wrapped.contains("cannot grant tools"), "{}", p.slug);
        assert_eq!(p.sha256.len(), 64);
    }
    // SECURITY: the one profile at this commit that says to override instructions is flagged, not obeyed.
    let flagged: Vec<&str> = r
        .profiles
        .iter()
        .filter(|p| !p.flags.is_empty())
        .map(|p| p.slug.as_str())
        .collect();
    assert!(
        flagged.contains(&"engineering-prompt-engineer"),
        "{flagged:?}"
    );
}

#[test]
fn labelled_tasks_route_no_worse_than_measured() {
    let dir = scratch("route");
    let r = roles::import_dir(&roster_root(), "msitarzewski/agency-agents@dca2ec4").unwrap();
    let mut db = CatDb::open(dir.join("roles.catdb")).unwrap();
    let t = roles::teach_roster(&mut db, &r).unwrap();
    assert_eq!(t.taught, 283);
    let tasks = std::fs::read_to_string(
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/nti12_role_tasks.jsonl"),
    )
    .unwrap();
    let (mut n, mut top1, mut listed) = (0usize, 0usize, 0usize);
    for line in tasks.lines().filter(|l| !l.trim().is_empty()) {
        let v: serde_json::Value = serde_json::from_str(line).unwrap();
        let (task, want) = (v["task"].as_str().unwrap(), v["division"].as_str().unwrap());
        let (picks, got) = roles::pick_with(&db, task, PickMode::Search { k: 5 }).unwrap();
        n += 1;
        top1 += usize::from(got == want);
        listed += usize::from(picks.iter().any(|p| p.division == want));
    }
    assert_eq!(n, 50);
    // Measured 2026-12-12: top-1 32/50 (64%), right division among the 5 suggestions 44/50 (88%).
    // Regression floors only; the plan's 80% top-1 gate is NOT met and is not claimed here.
    assert!(
        top1 >= 30,
        "top-1 {top1}/50 fell below the regression floor"
    );
    assert!(
        listed >= 42,
        "in-suggestions {listed}/50 fell below the regression floor"
    );
    let _ = std::fs::remove_dir_all(&dir);
}
