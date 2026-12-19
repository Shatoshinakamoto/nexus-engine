// =============================================================================
// File: crates/nexus-store/tests/fourth_mode_cap_contracts.rs
// @security NIST SP 800-53 SI-7 / SI-10 / AC-6 / CM-3 / SC-28, NIST SSDF PW.8, OWASP ASVS L2 V5,
//           CWE-20 / CWE-22 / CWE-89 / CWE-345 / CWE-400 / CWE-835
// Purpose: Fourth Model Mode Domain VII contract tests (SQLite-NX, 2026-12-07). Each test
//          compares the engine against an independent reference (brute force over a plain
//          Rust model, hand-written expected sets, closed-form formulas) or adversarial input,
//          and names the CAP ids it verifies on its FIRST doc line;
//          `scripts/fourth_mode_cap_evidence.py` reads those names (FM-V workflow).
// Scope:   unit scale, synthetic data. Speed claims are only checked where a test says so.
// Inputs:  synthetic in-memory data and private temp files (removed at the end).
// Run:     cargo test -p nexus-store --features sqlite-nx --test fourth_mode_cap_contracts
// Dependencies: the crate under test, rusqlite (second connection for tamper / snapshot
//          tests), serde_json, sha2.
// =============================================================================
#![cfg(feature = "sqlite-nx")]

use nexus_store::sqlite_nx::hybrid::{rrf_fuse, HybridQuery, DEFAULT_DIMS};
use nexus_store::sqlite_nx::ledger::{ClaimInput, SpanRef};
use nexus_store::sqlite_nx::page_codec::{decrypt_image, encrypt_image};
use nexus_store::sqlite_nx::sandbox::{
    actr_activation, rank_actr, subgoal, table_concept_map, ActrCandidate, ActrWeights,
    SubgoalOutcome,
};
use nexus_store::sqlite_nx::twin::{merkle_root, parse_rust, TwinFile};
use nexus_store::sqlite_nx::{SqliteNx, TIME_MAX};
use nexus_store::{
    compute_deterministic_embedding, cosine_similarity, EpisodicMemory, NexusStore, StoreError,
    TaskEdge, TaskNode,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::PathBuf;
use std::time::Instant;

const KEY: &[u8] = b"fmv-test-seal-key-0123456789abcdef";

fn prng(seed: u64) -> impl FnMut(u64) -> u64 {
    let mut x = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
    move |m| {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x % m.max(1)
    }
}

/// Private temp database path, removed (with -wal/-shm) by the guard.
struct TempDb(PathBuf);
impl TempDb {
    fn new(tag: &str) -> Self {
        let mut rnd = [0u8; 8];
        let t = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        rnd.copy_from_slice(
            &Sha256::digest(format!("{tag}{t}{:?}", std::thread::current().id()))[..8],
        );
        Self(std::env::temp_dir().join(format!("nxdb-{tag}-{}.db", hex_str(&rnd))))
    }
}
impl Drop for TempDb {
    fn drop(&mut self) {
        for ext in ["", "-wal", "-shm"] {
            let _ = std::fs::remove_file(format!("{}{ext}", self.0.display()));
        }
    }
}
fn hex_str(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn claim(s: &str, p: &str, o: &str, vf: i64, vu: Option<i64>) -> ClaimInput {
    ClaimInput {
        subject: s.into(),
        predicate: p.into(),
        object: o.into(),
        valid_from: vf,
        valid_until: vu,
        span: None,
    }
}

// ---------------------------------------------------------------------------- ledger

/// CAP-243: bitemporal ledger. After a random mix of records and supersessions, every
/// (Related, NOT verified by this test: CAP-1288, CAP-1296, CAP-1304, CAP-1312, CAP-1320, CAP-278.)
/// (valid_at, known_at) query equals a brute-force filter over a plain Rust copy of every row
/// ever written; old beliefs stay queryable; the HMAC chain verifies clean, and an edit, a
/// forged supersession or a deleted row made through a second connection is reported.
#[test]
fn cap243_bitemporal_ledger_matches_reference() {
    let tmp = TempDb::new("ledger");
    let db = SqliteNx::open(&tmp.0, KEY).unwrap();
    let mut r = prng(243);
    // reference rows: id -> (subject, object, vf, vu, rec, sup)
    let mut rows: BTreeMap<i64, (String, String, i64, i64, i64, i64)> = BTreeMap::new();
    let mut now = 1_000i64;
    for i in 0..200 {
        now += 1 + r(5) as i64;
        let s = format!("s{}", r(4));
        let vf = r(500) as i64;
        let vu = if r(3) == 0 {
            None
        } else {
            Some(vf + 1 + r(400) as i64)
        };
        let current: Vec<i64> = rows
            .iter()
            .filter(|(_, v)| v.5 == TIME_MAX)
            .map(|(k, _)| *k)
            .collect();
        if !current.is_empty() && r(3) == 0 {
            let old = current[r(current.len() as u64) as usize];
            let c = claim(&s, "p", &format!("o{i}"), vf, vu);
            let id = db.supersede_claim("t1", old, &c, now).unwrap();
            rows.get_mut(&old).unwrap().5 = now;
            rows.insert(
                id,
                (
                    s,
                    format!("o{i}"),
                    vf,
                    vu.unwrap_or(TIME_MAX),
                    now,
                    TIME_MAX,
                ),
            );
        } else {
            let id = db
                .record_claim("t1", &claim(&s, "p", &format!("o{i}"), vf, vu), now)
                .unwrap();
            rows.insert(
                id,
                (
                    s,
                    format!("o{i}"),
                    vf,
                    vu.unwrap_or(TIME_MAX),
                    now,
                    TIME_MAX,
                ),
            );
        }
    }
    // A superseded claim cannot be superseded again; another tenant cannot see t1 rows.
    let closed = *rows.iter().find(|(_, v)| v.5 != TIME_MAX).unwrap().0;
    assert!(matches!(
        db.supersede_claim("t1", closed, &claim("x", "p", "o", 0, None), now + 1),
        Err(StoreError::Validation(_))
    ));
    assert!(matches!(
        db.supersede_claim("t2", 1, &claim("x", "p", "o", 0, None), now + 1),
        Err(StoreError::NotFound(_))
    ));
    assert!(db
        .claims_as_of("t2", "s0", None, 100, now)
        .unwrap()
        .is_empty());
    for _ in 0..400 {
        let s = format!("s{}", r(4));
        let valid_at = r(900) as i64;
        let known_at = 1_000 + r((now - 1_000 + 10) as u64) as i64;
        let got: Vec<i64> = db
            .claims_as_of("t1", &s, Some("p"), valid_at, known_at)
            .unwrap()
            .iter()
            .map(|c| c.id)
            .collect();
        let want: Vec<i64> = rows
            .iter()
            .filter(|(_, v)| {
                v.0 == s && v.2 <= valid_at && valid_at < v.3 && v.4 <= known_at && known_at < v.5
            })
            .map(|(k, _)| *k)
            .collect();
        assert_eq!(got, want, "s={s} valid_at={valid_at} known_at={known_at}");
    }
    let rep = db.verify_chain("t1").unwrap();
    assert_eq!(rep.rows_checked, rows.len());
    assert!(rep.broken.is_empty());
    // Tamper through a second connection: object edit, forged supersession, deleted row.
    let raw = rusqlite::Connection::open(&tmp.0).unwrap();
    raw.execute("UPDATE nx_claims SET object = 'forged' WHERE id = 5", [])
        .unwrap();
    let open_id = *rows.iter().find(|(_, v)| v.5 == TIME_MAX).unwrap().0;
    raw.execute(
        "UPDATE nx_claims SET superseded_at = recorded_at + 1 WHERE id = ?1",
        [open_id],
    )
    .unwrap();
    raw.execute(
        "DELETE FROM nx_claim_edges WHERE relation = 'supersedes' AND to_claim = ?1",
        [closed],
    )
    .unwrap();
    let rep = db.verify_chain("t1").unwrap();
    assert!(
        rep.broken.contains(&5) && rep.broken.contains(&open_id) && rep.broken.contains(&closed),
        "{rep:?}"
    );
}

/// CAP-258: contradiction graph. `contradicts` edges are first-class: an entity view returns
/// (Related, NOT verified by this test: CAP-264.)
/// the subject's claims plus every contradiction open at known_at (with the counterpart claim
/// when it belongs to another subject); resolving hides it only for later known_at; edges
/// across tenants, self edges and caller-made `supersedes` edges are refused.
#[test]
fn cap258_contradiction_graph_is_preserved() {
    let db = SqliteNx::open_in_memory(KEY).unwrap();
    let a = db
        .record_claim("t", &claim("api", "timeout", "30s", 0, None), 10)
        .unwrap();
    let b = db
        .record_claim("t", &claim("api", "timeout", "60s", 0, None), 11)
        .unwrap();
    let c = db
        .record_claim("t", &claim("runbook", "timeout", "10s", 0, None), 12)
        .unwrap();
    let s = db
        .record_claim("t", &claim("api", "owner", "team-x", 0, None), 13)
        .unwrap();
    let e1 = db.link_claims("t", a, b, "contradicts", 20).unwrap();
    let e2 = db.link_claims("t", c, a, "contradicts", 21).unwrap();
    db.link_claims("t", s, a, "supports", 22).unwrap();
    let v = db.entity_view("t", "api", 5, 30).unwrap();
    assert_eq!(
        v.claims.iter().map(|c| c.id).collect::<Vec<_>>(),
        vec![a, b, s]
    );
    assert_eq!(v.open_contradictions.len(), 2);
    assert_eq!(
        (
            v.open_contradictions[0].edge_id,
            v.open_contradictions[0].counterpart.clone()
        ),
        (e1, None)
    );
    assert_eq!(v.open_contradictions[1].edge_id, e2);
    assert_eq!(
        v.open_contradictions[1]
            .counterpart
            .as_ref()
            .unwrap()
            .object,
        "10s"
    );
    // Before the edges were recorded nothing is open.
    assert!(db
        .entity_view("t", "api", 5, 19)
        .unwrap()
        .open_contradictions
        .is_empty());
    db.resolve_contradiction("t", e1, 40).unwrap();
    assert_eq!(
        db.entity_view("t", "api", 5, 39)
            .unwrap()
            .open_contradictions
            .len(),
        2
    );
    let later = db.entity_view("t", "api", 5, 41).unwrap();
    assert_eq!(
        later
            .open_contradictions
            .iter()
            .map(|o| o.edge_id)
            .collect::<Vec<_>>(),
        vec![e2]
    );
    assert!(db.resolve_contradiction("t", e1, 50).is_err());
    let other = db
        .record_claim("u", &claim("api", "timeout", "1s", 0, None), 10)
        .unwrap();
    assert!(matches!(
        db.link_claims("t", a, other, "contradicts", 60),
        Err(StoreError::NotFound(_))
    ));
    assert!(db.link_claims("t", a, a, "contradicts", 60).is_err());
    assert!(db.link_claims("t", a, b, "supersedes", 60).is_err());
    assert!(db
        .entity_view("u", "api", 5, 100)
        .unwrap()
        .open_contradictions
        .is_empty());
}

/// CAP-257: provenance lineage. A claim's span is stored with exact byte offsets, 1-indexed
/// (Related, NOT verified by this test: CAP-252.)
/// lines and SHA-256 of the span (checked against a brute-force count); lineage follows
/// `supports` edges hop by hop (BFS order, hop cap honoured); a source edited behind the
/// engine's back is flagged span_ok = false; bad spans and re-bound sources are refused.
#[test]
fn cap257_byte_exact_multi_hop_lineage() {
    let tmp = TempDb::new("lineage");
    let db = SqliteNx::open(&tmp.0, KEY).unwrap();
    let src = "line one\nthe API timeout is 30 seconds\nline three\nowner: team-x\n";
    db.put_source("t", "art_docs.md", src.as_bytes()).unwrap();
    assert!(db.put_source("t", "art_docs.md", b"other bytes").is_err());
    assert!(db.put_source("t", "../etc/passwd", b"x").is_err());
    let start = src.find("timeout").unwrap();
    let end = src.find("seconds").unwrap() + "seconds".len();
    let mut c1 = claim("api", "timeout", "30s", 0, None);
    c1.span = Some(SpanRef {
        artifact_id: "art_docs.md".into(),
        start_byte: start,
        end_byte: end,
    });
    let id1 = db.record_claim("t", &c1, 10).unwrap();
    let mut c2 = claim("api", "owner", "team-x", 0, None);
    let s2 = src.find("owner").unwrap();
    c2.span = Some(SpanRef {
        artifact_id: "art_docs.md".into(),
        start_byte: s2 - 11,
        end_byte: s2 + 5,
    });
    let id2 = db.record_claim("t", &c2, 11).unwrap();
    let id3 = db
        .record_claim("t", &claim("api", "sla", "99.9", 0, None), 12)
        .unwrap();
    let id4 = db
        .record_claim("t", &claim("api", "tier", "gold", 0, None), 13)
        .unwrap();
    // id4 <- id3 <- id1 ; id4 <- id2   (x <- y means y supports x)
    db.link_claims("t", id3, id4, "supports", 20).unwrap();
    db.link_claims("t", id2, id4, "supports", 21).unwrap();
    db.link_claims("t", id1, id3, "supports", 22).unwrap();
    let got = db
        .claims_as_of("t", "api", Some("timeout"), 1, 100)
        .unwrap();
    let p = got[0].provenance.clone().unwrap();
    let lines_before = |pos: usize| {
        1 + src.as_bytes()[..pos]
            .iter()
            .filter(|&&b| b == b'\n')
            .count()
    };
    assert_eq!((p.start_byte, p.end_byte), (start, end));
    assert_eq!(
        (p.line_start, p.line_end),
        (lines_before(start), lines_before(end - 1))
    );
    assert_eq!(
        p.span_sha256,
        hex_str(&Sha256::digest(&src.as_bytes()[start..end]))
    );
    let p2 = db.claims_as_of("t", "api", Some("owner"), 1, 100).unwrap()[0]
        .provenance
        .clone()
        .unwrap();
    assert_eq!((p2.line_start, p2.line_end), (3, 4)); // span crosses a newline
    let hops: Vec<(i64, usize, bool)> = db
        .lineage("t", id4, 16)
        .unwrap()
        .iter()
        .map(|h| (h.claim_id, h.hop, h.span_ok))
        .collect();
    assert_eq!(
        hops,
        vec![
            (id4, 0, false),
            (id2, 1, true),
            (id3, 1, false),
            (id1, 2, true)
        ]
    );
    assert_eq!(db.lineage("t", id4, 1).unwrap().len(), 3);
    let mut bad = claim("api", "x", "y", 0, None);
    bad.span = Some(SpanRef {
        artifact_id: "art_docs.md".into(),
        start_byte: 5,
        end_byte: src.len() + 1,
    });
    assert!(db.record_claim("t", &bad, 30).is_err());
    bad.span = Some(SpanRef {
        artifact_id: "art_docs.md".into(),
        start_byte: 5,
        end_byte: 5,
    });
    assert!(db.record_claim("t", &bad, 30).is_err());
    bad.span = Some(SpanRef {
        artifact_id: "art_missing".into(),
        start_byte: 0,
        end_byte: 1,
    });
    assert!(db.record_claim("t", &bad, 30).is_err());
    // Drift: edit the source bytes behind the engine.
    let raw = rusqlite::Connection::open(&tmp.0).unwrap();
    let edited = src.replace("30 seconds", "90 seconds");
    raw.execute("UPDATE nx_sources SET bytes = ?1", [edited.as_bytes()])
        .unwrap();
    let hops = db.lineage("t", id4, 16).unwrap();
    assert!(!hops.iter().find(|h| h.claim_id == id1).unwrap().span_ok);
    assert!(hops.iter().find(|h| h.claim_id == id2).unwrap().span_ok);
}

// ---------------------------------------------------------------------------- hybrid

const VOCAB: &[&str] = &[
    "sqlite", "vector", "graph", "ledger", "twin", "cursor", "kernel", "cache", "proof", "mesh",
];

/// CAP-242 CAP-540: hybrid tri-engine query. Lexical hits are exactly the visible documents
/// (Related, NOT verified by this test: CAP-1287, CAP-1295, CAP-1303, CAP-1311, CAP-1319.)
/// sharing a query token; the cosine list equals brute-force cosine order; the graph list
/// equals brute-force BFS from the seeds; the fused order and scores equal an independent RRF;
/// a write made by another connection between engines is invisible to all three (one
/// snapshot) and visible to the next query; as-of returns the old version; contradictions
/// between hits are preserved. (CAP-540 is the HTTP route; its route test is in nexus-runtime.)
#[test]
fn cap242_540_hybrid_tri_engine_single_snapshot() {
    let tmp = TempDb::new("hybrid");
    let db = SqliteNx::open(&tmp.0, KEY).unwrap();
    let mut r = prng(242);
    let mut bodies: BTreeMap<String, String> = BTreeMap::new();
    for i in 0..40 {
        let words: Vec<&str> = (0..4)
            .map(|_| VOCAB[r(VOCAB.len() as u64) as usize])
            .collect();
        let body = format!("doc {i} {}", words.join(" "));
        let id = format!("d{i:02}");
        db.put_doc("t", &id, &body, None, 0, None, 100).unwrap();
        bodies.insert(id, body);
    }
    let mut edges: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for _ in 0..60 {
        let (a, b) = (format!("d{:02}", r(40)), format!("d{:02}", r(40)));
        if a != b {
            db.link_docs("t", &a, &b, "links").unwrap();
            edges.entry(a).or_default().push(b);
        }
    }
    db.link_docs("t", "d01", "d02", "contradicts").unwrap();
    db.put_doc("u", "d00", "sqlite ledger other tenant", None, 0, None, 100)
        .unwrap();

    let q = HybridQuery {
        text: "ledger twin".into(),
        seeds: vec!["d01".into(), "d03".into()],
        depth: 2,
        k: 100,
        ..Default::default()
    };
    let mut writer = rusqlite::Connection::open(&tmp.0).unwrap();
    let mut probe = |stage: &str| {
        if stage == "lexical" {
            // A concurrent writer adds a matching, linked document mid-query.
            let tx = writer.transaction().unwrap();
            let emb = nexus_store::encode_embedding_blob(&compute_deterministic_embedding(
                "ledger twin late",
                DEFAULT_DIMS,
            ));
            tx.execute(
                "INSERT INTO nx_docs (tenant, doc_id, body, embedding, valid_from, valid_until, recorded_at, superseded_at) VALUES ('t','late','ledger twin late',?1,0,?2,100,?2)",
                rusqlite::params![emb, TIME_MAX],
            ).unwrap();
            tx.execute("INSERT INTO nx_doc_edges (tenant, src, dst, relation) VALUES ('t','d01','late','links')", []).unwrap();
            tx.commit().unwrap();
        }
    };
    let res = db.hybrid_query_probe("t", &q, &mut probe).unwrap();
    assert!(!res.lexical.contains(&"late".to_string()));
    assert!(
        !res.vector.contains(&"late".to_string()),
        "vector engine saw a write from after the snapshot"
    );
    assert!(
        !res.graph.iter().any(|g| g.0 == "late"),
        "graph engine saw a write from after the snapshot"
    );
    // Lexical: same set as brute-force token match.
    let want_lex: BTreeSet<String> = bodies
        .iter()
        .filter(|(_, b)| b.split(' ').any(|w| w == "ledger" || w == "twin"))
        .map(|(k, _)| k.clone())
        .collect();
    assert_eq!(
        res.lexical.iter().cloned().collect::<BTreeSet<_>>(),
        want_lex
    );
    // Vector: brute-force cosine order (ties by id).
    let qv = compute_deterministic_embedding("ledger twin", DEFAULT_DIMS);
    let mut cos: Vec<(f64, String)> = bodies
        .iter()
        .map(|(k, b)| {
            (
                cosine_similarity(&qv, &compute_deterministic_embedding(b, DEFAULT_DIMS)),
                k.clone(),
            )
        })
        .collect();
    cos.sort_by(|a, b| b.0.total_cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    assert_eq!(res.vector, cos.into_iter().map(|c| c.1).collect::<Vec<_>>());
    // Graph: brute-force BFS, ordered by (hop, id).
    let mut hop: BTreeMap<String, usize> = BTreeMap::new();
    let mut dq: VecDeque<(String, usize)> = VecDeque::new();
    for s in ["d01", "d03"] {
        hop.insert(s.into(), 0);
        dq.push_back((s.into(), 0));
    }
    while let Some((u, h)) = dq.pop_front() {
        if h == 2 {
            continue;
        }
        for v in edges.get(&u).cloned().unwrap_or_default() {
            if !hop.contains_key(&v) {
                hop.insert(v.clone(), h + 1);
                dq.push_back((v, h + 1));
            }
        }
    }
    let mut want_graph: Vec<(String, usize)> = hop.into_iter().collect();
    want_graph.sort_by(|a, b| a.1.cmp(&b.1).then_with(|| a.0.cmp(&b.0)));
    assert_eq!(res.graph, want_graph);
    // Fusion: independent RRF.
    let mut score: BTreeMap<String, f64> = BTreeMap::new();
    let gids: Vec<String> = res.graph.iter().map(|g| g.0.clone()).collect();
    for list in [&res.lexical, &res.vector, &gids] {
        for (i, id) in list.iter().enumerate() {
            *score.entry(id.clone()).or_default() += 1.0 / (60.0 + (i + 1) as f64);
        }
    }
    let mut fused: Vec<(String, f64)> = score.into_iter().collect();
    fused.sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    let got: Vec<(String, f64)> = res
        .hits
        .iter()
        .map(|h| (h.doc_id.clone(), h.rrf_score))
        .collect();
    assert_eq!(got.len(), fused.len().min(100));
    for (g, w) in got.iter().zip(&fused) {
        assert_eq!(g.0, w.0);
        assert!((g.1 - w.1).abs() < 1e-12);
    }
    assert_eq!(
        rrf_fuse(&[&res.lexical, &res.vector, &gids]).len(),
        fused.len()
    );
    assert!(res
        .contradictions
        .contains(&("d01".to_string(), "d02".to_string())));
    assert!(
        res.hits.iter().all(|h| bodies[&h.doc_id] == h.body),
        "other tenant's doc leaked"
    );
    // Next query sees the committed write.
    let res2 = db.hybrid_query("t", &q).unwrap();
    assert!(res2.lexical.contains(&"late".to_string()) && res2.graph.iter().any(|g| g.0 == "late"));
    // As-of: a new version at t=200; known_at 150 still returns the old body.
    db.put_doc("t", "d05", "rewritten ledger", None, 0, None, 200)
        .unwrap();
    let q_old = HybridQuery {
        text: "doc 5".into(),
        k: 100,
        known_at: Some(150),
        ..Default::default()
    };
    let old = db.hybrid_query("t", &q_old).unwrap();
    assert_eq!(
        old.hits.iter().find(|h| h.doc_id == "d05").unwrap().body,
        bodies["d05"]
    );
    let now = db
        .hybrid_query(
            "t",
            &HybridQuery {
                text: "rewritten".into(),
                k: 5,
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(now.hits[0].body, "rewritten ledger");
    let before = db.hybrid_query("t", &q).unwrap();
    // Bounds and hostile text.
    assert!(db
        .hybrid_query(
            "t",
            &HybridQuery {
                text: "x".into(),
                k: 0,
                ..Default::default()
            }
        )
        .is_err());
    assert!(db
        .hybrid_query(
            "t",
            &HybridQuery {
                text: "x".into(),
                depth: 9,
                ..Default::default()
            }
        )
        .is_err());
    for hostile in [
        "\" OR 1=1 --",
        "NEAR(a b)",
        "*",
        "'; DROP TABLE nx_docs; --",
        "ledger) OR (twin",
    ] {
        db.hybrid_query(
            "t",
            &HybridQuery {
                text: hostile.into(),
                k: 5,
                ..Default::default()
            },
        )
        .unwrap();
    }
    assert_eq!(db.hybrid_query("t", &q).unwrap(), before);
}

// ---------------------------------------------------------------------------- twin

const SAMPLE: &str = r#"
use std::process::Command;

pub mod net {
    pub fn fetch(url: &str) -> String {
        helper(url)
    }
    fn helper(u: &str) -> String {
        u.to_string()
    }
}

pub struct Runner {
    name: String,
}

impl Runner {
    pub fn run(&self) {
        let cmd = std::env::var("CMD").unwrap();
        let full = format!("{} --x", cmd);
        Command::new(full).spawn().unwrap();
        println!("{}", net::fetch("a"));
    }
    pub fn safe(&self) {
        Command::new("ls").arg("-l").spawn().unwrap();
    }
}

pub trait Job {
    fn go(&self) {
        let mut line = String::new();
        std::io::stdin().read_line(&mut line).unwrap();
        std::fs::write("out.txt", line).unwrap();
    }
}

pub enum Mode { A, B }
pub const LIMIT: usize = 3;
"#;

/// CAP-246: code digital twin. A real Rust parse of a sample file yields exactly the
/// (Related, NOT verified by this test: CAP-1289, CAP-1297, CAP-1305, CAP-1313, CAP-1321, CAP-274.)
/// expected symbols (qualified names, kinds, lines found by text search), AST parent links,
/// call edges (including a call inside println!), and the two real taint flows
/// (env::var -> Command::new via `cmd`/`full`, stdin read_line -> fs::write) and no flow for
/// literal arguments; stored rows match the parse, and blast radius equals brute-force
/// reverse BFS on a random call graph. Bad paths and syntax errors are refused.
#[test]
fn cap246_code_twin_ast_calls_taint() {
    let p = parse_rust("src/sample.rs", SAMPLE).unwrap();
    let line_of = |needle: &str| SAMPLE.lines().position(|l| l.contains(needle)).unwrap() + 1;
    let syms: BTreeSet<(String, String, usize)> = p
        .symbols
        .iter()
        .map(|s| (s.qual_name.clone(), s.kind.clone(), s.line))
        .collect();
    let want: BTreeSet<(String, String, usize)> = [
        ("net", "mod", line_of("pub mod net")),
        ("net::fetch", "fn", line_of("pub fn fetch")),
        ("net::helper", "fn", line_of("fn helper")),
        ("Runner", "struct", line_of("pub struct Runner")),
        ("Runner::run", "method", line_of("pub fn run")),
        ("Runner::safe", "method", line_of("pub fn safe")),
        ("Job", "trait", line_of("pub trait Job")),
        ("Job::go", "trait_fn", line_of("fn go")),
        ("Mode", "enum", line_of("pub enum Mode")),
        ("LIMIT", "const", line_of("pub const LIMIT")),
    ]
    .into_iter()
    .map(|(a, b, c)| (a.to_string(), b.to_string(), c))
    .collect();
    assert_eq!(syms, want);
    let impl_node = p.ast.iter().find(|n| n.kind == "impl").unwrap();
    let run_node = p.ast.iter().find(|n| n.name == "run").unwrap();
    assert_eq!(run_node.parent_id, Some(impl_node.node_id));
    assert!(run_node.line_end > run_node.line_start);
    let calls: BTreeSet<(String, String)> = p
        .calls
        .iter()
        .map(|c| (c.caller.clone(), c.callee_short.clone()))
        .collect();
    for (a, b) in [
        ("net::fetch", "helper"),
        ("Runner::run", "var"),
        ("Runner::run", "new"),
        ("Runner::run", "spawn"),
        ("Runner::run", "fetch"),
        ("Runner::safe", "arg"),
        ("Job::go", "read_line"),
        ("Job::go", "write"),
    ] {
        assert!(
            calls.contains(&(a.to_string(), b.to_string())),
            "missing call {a} -> {b}"
        );
    }
    let flows: BTreeSet<(String, String, String, String)> = p
        .taint
        .iter()
        .map(|t| {
            (
                t.function.clone(),
                t.variable.clone(),
                t.source.clone(),
                t.sink.clone(),
            )
        })
        .collect();
    let want_flows: BTreeSet<(String, String, String, String)> = [
        ("Runner::run", "full", "env::var", "Command::new"),
        ("Job::go", "line", "io::read_line", "fs::write"),
    ]
    .into_iter()
    .map(|(a, b, c, d)| (a.into(), b.into(), c.into(), d.into()))
    .collect();
    assert_eq!(flows, want_flows);
    assert_eq!(
        p.taint
            .iter()
            .find(|t| t.sink == "Command::new")
            .unwrap()
            .line,
        line_of("Command::new(full)")
    );
    // Stored twin rows match the parse.
    let db = SqliteNx::open_in_memory(KEY).unwrap();
    db.twin_sync(
        "t",
        &[TwinFile {
            path: "src/sample.rs".into(),
            content: SAMPLE.into(),
        }],
        true,
    )
    .unwrap();
    let info = db.twin_query("t", "fetch").unwrap();
    assert_eq!(info.definitions.len(), 1);
    assert_eq!(
        info.callers
            .iter()
            .map(|c| c.caller.as_str())
            .collect::<Vec<_>>(),
        vec!["Runner::run"]
    );
    assert_eq!(db.twin_taint_flows("t").unwrap().len(), 2);
    assert!(db.twin_query("u", "fetch").unwrap().definitions.is_empty());
    // Refusals.
    for bad in [
        "../x.rs",
        "/abs.rs",
        "a/../b.rs",
        "C:/x.rs",
        "x.py",
        "a\\b.rs",
        "",
    ] {
        assert!(parse_rust(bad, "fn a() {}").is_err(), "{bad}");
    }
    let rep = db
        .twin_sync(
            "t",
            &[TwinFile {
                path: "src/broken.rs".into(),
                content: "fn (".into(),
            }],
            false,
        )
        .unwrap();
    assert_eq!(rep.failed.len(), 1);
    // Blast radius vs brute force on a random call graph across 6 files.
    let mut r = prng(539);
    let mut callees: Vec<BTreeSet<usize>> = vec![BTreeSet::new(); 30];
    for _ in 0..55 {
        let (a, b) = (r(30) as usize, r(30) as usize);
        if a != b {
            callees[a].insert(b);
        }
    }
    let mut files = Vec::new();
    for f in 0..6 {
        let mut src = String::new();
        for (i, cs) in callees.iter().enumerate().skip(f * 5).take(5) {
            let body: String = cs.iter().map(|c| format!("f{c}(); ")).collect();
            src.push_str(&format!("pub fn f{i}() {{ {body}}}\n"));
        }
        files.push(TwinFile {
            path: format!("src/m{f}.rs"),
            content: src,
        });
    }
    db.twin_sync("g", &files, true).unwrap();
    for target in 0..30usize {
        for depth in [1usize, 3, 8] {
            let mut hop: BTreeMap<usize, usize> = BTreeMap::from([(target, 0)]);
            let mut dq = VecDeque::from([target]);
            while let Some(u) = dq.pop_front() {
                if hop[&u] == depth {
                    continue;
                }
                for (caller, cs) in callees.iter().enumerate() {
                    if cs.contains(&u) && !hop.contains_key(&caller) {
                        hop.insert(caller, hop[&u] + 1);
                        dq.push_back(caller);
                    }
                }
            }
            let mut want: Vec<(String, usize)> =
                hop.iter().map(|(k, v)| (format!("f{k}"), *v)).collect();
            want.sort_by(|a, b| a.1.cmp(&b.1).then_with(|| a.0.cmp(&b.0)));
            let got = db.twin_impact("g", &format!("f{target}"), depth).unwrap();
            assert_eq!(got.names, want, "target f{target} depth {depth}");
            let want_files: BTreeSet<String> =
                hop.keys().map(|k| format!("src/m{}.rs", k / 5)).collect();
            assert_eq!(got.files.into_iter().collect::<BTreeSet<_>>(), want_files);
        }
    }
    assert!(db.twin_impact("g", "f1", 9).is_err());
}

/// CAP-247: incremental twin sync on file save. With 300 indexed files, saving one file
/// (Related, NOT verified by this test: CAP-1290, CAP-1298, CAP-1306, CAP-1314, CAP-1322.)
/// re-parses exactly that file (a full re-sync re-parses 1 and skips 299 by SHA-256); the
/// Merkle root equals a reference root over (path, sha256) and returns to the old value when
/// the edit is reverted; deleted files leave the twin in full-sync mode; and the median
/// on-save delta re-index of an 80-line file is under 15 ms (measured, printed).
#[test]
fn cap247_incremental_sync_on_save_under_15ms() {
    let db = SqliteNx::open_in_memory(KEY).unwrap();
    let file = |i: usize, salt: usize| -> String {
        let mut s = String::new();
        for j in 0..20 {
            s.push_str(&format!(
                "pub fn f{i}_{j}(x: u32) -> u32 {{\n    let y = x + {salt};\n    g{j}(y)\n}}\n"
            ));
        }
        s
    };
    let mut files: Vec<TwinFile> = (0..300)
        .map(|i| TwinFile {
            path: format!("src/m{i:03}.rs"),
            content: file(i, 0),
        })
        .collect();
    let rep = db.twin_sync("t", &files, true).unwrap();
    assert_eq!((rep.parsed.len(), rep.unchanged), (300, 0));
    let reference = |fs: &[TwinFile]| {
        let m: BTreeMap<String, String> = fs
            .iter()
            .map(|f| {
                (
                    f.path.clone(),
                    hex_str(&Sha256::digest(f.content.as_bytes())),
                )
            })
            .collect();
        merkle_root(&m)
    };
    let root0 = rep.merkle_root.clone();
    assert_eq!(root0, reference(&files));
    let save = db.twin_on_save("t", "src/m007.rs", &file(7, 1)).unwrap();
    assert_eq!(save.parsed, vec!["src/m007.rs".to_string()]);
    files[7].content = file(7, 1);
    assert_eq!(save.merkle_root, reference(&files));
    assert_ne!(save.merkle_root, root0);
    files[7].content = file(7, 0);
    let full = db.twin_sync("t", &files, true).unwrap();
    assert_eq!((full.parsed.len(), full.unchanged), (1, 299));
    assert_eq!(full.merkle_root, root0);
    let removed = db.twin_sync("t", &files[..299], true).unwrap();
    assert_eq!(removed.removed, vec!["src/m299.rs".to_string()]);
    assert_eq!(removed.merkle_root, reference(&files[..299]));
    assert!(db.twin_query("t", "f299_0").unwrap().definitions.is_empty());
    let mut times = Vec::new();
    for k in 0..7 {
        let t0 = Instant::now();
        let r = db
            .twin_on_save("t", "src/m010.rs", &file(10, k + 1))
            .unwrap();
        times.push(t0.elapsed().as_secs_f64() * 1e3);
        assert_eq!(r.parsed.len(), 1);
    }
    times.sort_by(f64::total_cmp);
    let median = times[times.len() / 2];
    println!("cap247 on-save delta re-index median {median:.3} ms over {} saves (80-line file, 299 others indexed)", times.len());
    assert!(median < 15.0, "median {median} ms");
}

// ---------------------------------------------------------------------------- sandbox

/// CAP-267: read-only authorizer sandbox. A model-written SELECT sees only its tenant's
/// (Related, NOT verified by this test: CAP-1293, CAP-1301, CAP-1309, CAP-1317, CAP-250.)
/// rows through the sandbox views; direct table reads, sqlite_master, ATTACH, PRAGMA,
/// INSERT/UPDATE/DELETE, DDL, transaction control, non-allow-listed functions,
/// load_extension, VACUUM INTO and stacked statements are refused by SQLite's authorizer
/// or the pre-check; a runaway recursive CTE is interrupted; the database is unchanged and
/// normal writes work afterwards (authorizer removed).
#[test]
fn cap267_readonly_authorizer_sandbox() {
    let db = SqliteNx::open_in_memory(KEY).unwrap();
    db.record_claim("t", &claim("api", "timeout", "30s", 0, None), 10)
        .unwrap();
    db.record_claim("t", &claim("api", "owner", "x", 0, None), 11)
        .unwrap();
    db.record_claim("other", &claim("secret", "k", "v", 0, None), 12)
        .unwrap();
    let ok = db
        .sandboxed_select(
            "t",
            "SELECT subject, object FROM claims WHERE predicate = ?1",
            &[json!("timeout")],
            100,
        )
        .unwrap();
    assert_eq!(ok.rows, vec![vec![json!("api"), json!("30s")]]);
    let all = db
        .sandboxed_select("t", "SELECT count(*) AS n FROM claims", &[], 100)
        .unwrap();
    assert_eq!(all.rows[0][0], json!(2));
    let rec = db
        .sandboxed_select("t", "WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM c WHERE x < 5) SELECT sum(x) FROM c", &[], 10)
        .unwrap();
    assert_eq!(rec.rows[0][0], json!(15));
    for bad in [
        "SELECT * FROM nx_claims",
        "SELECT * FROM main.nx_claims WHERE tenant = 'other'",
        "SELECT * FROM sqlite_master",
        "SELECT * FROM nx_sources",
        "ATTACH DATABASE 'x.db' AS x",
        "PRAGMA writable_schema = 1",
        "PRAGMA table_info(nx_claims)",
        "DELETE FROM claims",
        "INSERT INTO nx_claims (id) VALUES (999)",
        "UPDATE nx_claims SET object = 'x'",
        "CREATE TABLE evil (x)",
        "DROP TABLE nx_claims",
        "BEGIN",
        "SELECT randomblob(16)",
        "SELECT load_extension('evil')",
        "VACUUM INTO 'copy.db'",
        "SELECT 1; DROP TABLE nx_claims",
        "SELECT * FROM claims; SELECT 2",
    ] {
        assert!(
            db.sandboxed_select("t", bad, &[], 10).is_err(),
            "not refused: {bad}"
        );
    }
    let t0 = Instant::now();
    let runaway = db.sandboxed_select(
        "t",
        "WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM c) SELECT count(*) FROM c",
        &[],
        10,
    );
    assert!(runaway.is_err());
    assert!(t0.elapsed().as_secs() < 30);
    assert!(db
        .sandboxed_select("bad tenant'", "SELECT 1", &[], 10)
        .is_err());
    // Nothing changed, other tenant intact, normal writes still work.
    assert_eq!(
        db.claims_as_of("other", "secret", None, 1, 100)
            .unwrap()
            .len(),
        1
    );
    db.record_claim("t", &claim("api", "tier", "gold", 0, None), 20)
        .unwrap();
    assert!(db.verify_chain("t").unwrap().broken.is_empty());
    let n = db
        .sandboxed_select("t", "SELECT count(*) FROM claims", &[], 10)
        .unwrap();
    assert_eq!(n.rows[0][0], json!(3));
}

/// CAP-253: table concept maps. Column kind, null ratio, distinct count, min/median/max and
/// (Related, NOT verified by this test: CAP-263.)
/// the first three sample rows equal a brute-force computation on random 1,000-row tables;
/// the sandbox attaches the same map to its result.
#[test]
fn cap253_table_concept_map_matches_reference() {
    let mut r = prng(253);
    for trial in 0..20 {
        let n = if trial == 0 { 0 } else { 1 + r(1000) as usize };
        let cols = vec![
            "i".to_string(),
            "f".to_string(),
            "s".to_string(),
            "m".to_string(),
        ];
        let rows: Vec<Vec<Value>> = (0..n)
            .map(|_| {
                vec![
                    if r(5) == 0 {
                        Value::Null
                    } else {
                        json!(r(50) as i64 - 25)
                    },
                    if r(7) == 0 {
                        Value::Null
                    } else {
                        json!((r(10_000) as f64) / 7.0)
                    },
                    json!(format!("w{}", r(30))),
                    if r(2) == 0 { json!(1) } else { json!("x") },
                ]
            })
            .collect();
        let m = table_concept_map(&cols, &rows);
        assert_eq!(m.row_count, n);
        assert_eq!(
            m.sample_rows,
            rows.iter().take(3).cloned().collect::<Vec<_>>()
        );
        for (ci, prof) in m.columns.iter().enumerate() {
            let cells: Vec<&Value> = rows.iter().map(|row| &row[ci]).collect();
            let nulls = cells.iter().filter(|v| v.is_null()).count();
            assert_eq!(
                prof.null_ratio,
                if n == 0 { 0.0 } else { nulls as f64 / n as f64 }
            );
            let distinct: BTreeSet<String> = cells
                .iter()
                .filter(|v| !v.is_null())
                .map(|v| v.to_string())
                .collect();
            assert_eq!(prof.distinct, distinct.len());
            let mut nums: Vec<f64> = cells.iter().filter_map(|v| v.as_f64()).collect();
            nums.sort_by(f64::total_cmp);
            if nums.is_empty() {
                assert_eq!((prof.min, prof.median, prof.max), (None, None, None));
            } else {
                let k = nums.len();
                let med = if k % 2 == 1 {
                    nums[k / 2]
                } else {
                    (nums[k / 2 - 1] + nums[k / 2]) / 2.0
                };
                assert_eq!(
                    (prof.min, prof.median, prof.max),
                    (Some(nums[0]), Some(med), Some(nums[k - 1]))
                );
            }
            let want_kind = match ci {
                _ if n == 0 => "null",
                0 if nulls == n => "null",
                0 => "integer",
                1 if nulls == n => "null",
                1 => "real",
                2 => "text",
                _ => {
                    let ints = cells.iter().filter(|v| v.is_i64()).count();
                    if ints == 0 {
                        "text"
                    } else if ints == n {
                        "integer"
                    } else {
                        "mixed"
                    }
                }
            };
            assert_eq!(prof.kind, want_kind, "col {ci} trial {trial}");
        }
    }
    let db = SqliteNx::open_in_memory(KEY).unwrap();
    for i in 0..9 {
        db.record_claim(
            "t",
            &claim("s", "p", &format!("{}", i * 2), i, None),
            10 + i,
        )
        .unwrap();
    }
    let res = db
        .sandboxed_select("t", "SELECT valid_from AS v, object FROM claims", &[], 100)
        .unwrap();
    assert_eq!(res.concept_map, table_concept_map(&res.columns, &res.rows));
    assert_eq!(res.concept_map.columns[0].median, Some(4.0));
}

/// CAP-249: savepoint-bound speculative sub-goals. A failed verifier, an error or a panic
/// (Related, NOT verified by this test: CAP-1292, CAP-1300, CAP-1308, CAP-1316, CAP-014.)
/// rolls back both the database rows written in the sub-goal and the caller's state snapshot
/// (a stand-in for SSM state); a passing verifier keeps both; an inner failed sub-goal inside
/// a committed outer one removes only the inner writes; random nested plans match a model.
#[test]
fn cap249_savepoint_subgoals_roll_back_db_and_state() {
    let db = SqliteNx::open_in_memory(KEY).unwrap();
    let count = |c: &rusqlite::Connection| -> i64 {
        c.query_row("SELECT count(*) FROM nx_doc_edges", [], |r| r.get(0))
            .unwrap()
    };
    let add = |c: &rusqlite::Connection, k: usize| {
        c.execute(
            "INSERT INTO nx_doc_edges (tenant, src, dst, relation) VALUES ('t', ?1, 'x', 'links')",
            [format!("s{k}")],
        )
        .map(|_| ())
    };
    let mut ssm = vec![0.5f32; 8];
    let out = db
        .speculative_subgoal(
            1,
            &mut ssm,
            |c, s| {
                add(c, 1)?;
                s[0] = 9.0;
                Ok(1)
            },
            |_, _, _| false,
        )
        .unwrap();
    assert_eq!(out, SubgoalOutcome::RolledBack);
    assert_eq!(ssm, vec![0.5f32; 8]);
    let out = db
        .speculative_subgoal(
            2,
            &mut ssm,
            |c, s| {
                add(c, 2)?;
                s[1] = 7.0;
                Ok(2)
            },
            |v, s, c| *v == 2 && s[1] == 7.0 && count(c) == 1,
        )
        .unwrap();
    assert_eq!(out, SubgoalOutcome::Committed(2));
    assert_eq!(ssm[1], 7.0);
    let err = db.speculative_subgoal(
        3,
        &mut ssm,
        |c, s| {
            add(c, 3)?;
            s[2] = 1.0;
            Err::<(), _>(StoreError::Validation("tool failed".into()))
        },
        |_, _, _| true,
    );
    assert!(err.is_err());
    assert_eq!(ssm[2], 0.5);
    let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _ = db.speculative_subgoal(
            4,
            &mut ssm,
            |c, s| -> Result<(), StoreError> {
                add(c, 4)?;
                s[3] = 3.0;
                panic!("verifier crashed")
            },
            |_, _, _| true,
        );
    }));
    assert!(panicked.is_err());
    assert_eq!(ssm[3], 0.5);
    // Nested: outer commits, inner fails.
    let out = db
        .speculative_subgoal(
            5,
            &mut ssm,
            |c, s| {
                add(c, 5)?;
                s[4] = 5.0;
                let inner = subgoal(
                    c,
                    6,
                    s,
                    |c2, s2| {
                        add(c2, 6)?;
                        s2[5] = 6.0;
                        Ok(())
                    },
                    |_, _, _| false,
                )?;
                assert_eq!(inner, SubgoalOutcome::RolledBack);
                Ok(())
            },
            |_, _, _| true,
        )
        .unwrap();
    assert_eq!(out, SubgoalOutcome::Committed(()));
    assert_eq!((ssm[4], ssm[5]), (5.0, 0.5));
    let mut model: BTreeSet<String> = ["s2", "s5"].iter().map(|s| s.to_string()).collect();
    let rows = |db: &SqliteNx| -> BTreeSet<String> {
        let r = db
            .sandboxed_select("t", "SELECT src FROM doc_edges", &[], 1000)
            .unwrap();
        r.rows
            .iter()
            .map(|row| row[0].as_str().unwrap().to_string())
            .collect()
    };
    assert_eq!(rows(&db), model);
    // Random two-level plans vs a model.
    let mut r = prng(249);
    for k in 0..60usize {
        let (outer_ok, inner_ok) = (r(2) == 0, r(2) == 0);
        let mut st = 0u32;
        let (a, b) = (100 + 2 * k, 101 + 2 * k);
        db.speculative_subgoal(
            10,
            &mut st,
            |c, s| {
                add(c, a)?;
                *s += 1;
                subgoal(
                    c,
                    11,
                    s,
                    |c2, s2| {
                        add(c2, b)?;
                        *s2 += 10;
                        Ok(())
                    },
                    |_, _, _| inner_ok,
                )?;
                Ok(())
            },
            |_, _, _| outer_ok,
        )
        .unwrap();
        if outer_ok {
            model.insert(format!("s{a}"));
            if inner_ok {
                model.insert(format!("s{b}"));
            }
        }
        assert_eq!(
            st,
            if outer_ok {
                1 + if inner_ok { 10 } else { 0 }
            } else {
                0
            }
        );
    }
    assert_eq!(rows(&db), model);
}

/// CAP-256: migration simulator. A proposed migration runs in an in-memory copy; the real
/// (Related, NOT verified by this test: CAP-271.)
/// database is untouched; a breaking migration is reported not-ok (foreign-key failure);
/// ATTACH / PRAGMA / VACUUM are refused; applying needs a sign-off bound to the exact SQL
/// and database image, so a stale or unapproved migration is refused; an approved one
/// applies and its sign-off is used up.
#[test]
fn cap256_migration_simulator_with_signoff() {
    let tmp = TempDb::new("migrate");
    let db = SqliteNx::open(&tmp.0, KEY).unwrap();
    let a = db
        .record_claim("t", &claim("a", "p", "o", 0, None), 10)
        .unwrap();
    let b = db
        .record_claim("t", &claim("b", "p", "o", 0, None), 11)
        .unwrap();
    db.link_claims("t", a, b, "supports", 12).unwrap();
    let has_col = || {
        let c = rusqlite::Connection::open(&tmp.0).unwrap();
        let n: i64 = c
            .query_row(
                "SELECT count(*) FROM pragma_table_info('nx_docs') WHERE name = 'lang'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        n == 1
    };
    let good =
        "ALTER TABLE nx_docs ADD COLUMN lang TEXT; CREATE INDEX nx_docs_lang ON nx_docs(lang);";
    let rep = db.simulate_migration(good).unwrap();
    assert!(rep.ok && rep.executed && rep.integrity == "ok", "{rep:?}");
    assert!(!has_col(), "simulation touched the real database");
    assert!(
        db.apply_migration(good).is_err(),
        "applied without sign-off"
    );
    let bad = "DELETE FROM nx_claims WHERE id = 1;";
    let rb = db.simulate_migration(bad).unwrap();
    assert!(!rb.ok, "{rb:?}");
    assert_eq!(db.claims_as_of("t", "a", None, 1, 100).unwrap().len(), 1);
    for evil in [
        "ATTACH DATABASE 'x.db' AS x;",
        "PRAGMA foreign_keys = OFF; DELETE FROM nx_claims;",
        "VACUUM INTO 'x.db';",
        "SELECT load_extension('e');",
    ] {
        assert!(
            db.simulate_migration(evil).map(|r| !r.ok).unwrap_or(true),
            "{evil}"
        );
    }
    assert_eq!(db.claims_as_of("t", "a", None, 1, 100).unwrap().len(), 1);
    // Stale token: approve, then the database changes before apply.
    db.approve_migration(&rep.token, "owner", 20).unwrap();
    db.record_claim("t", &claim("c", "p", "o", 0, None), 21)
        .unwrap();
    assert!(db.apply_migration(good).is_err(), "stale sign-off accepted");
    // Fresh simulate + approve + apply.
    let rep2 = db.simulate_migration(good).unwrap();
    assert_ne!(rep2.token, rep.token);
    db.approve_migration(&rep2.token, "owner", 30).unwrap();
    let applied = db.apply_migration(good).unwrap();
    assert!(applied.ok);
    assert!(has_col());
    assert!(db.apply_migration(good).is_err(), "sign-off reused");
    assert!(db.approve_migration("zz", "owner", 1).is_err());
}

/// CAP-265: ACT-R ranking. Activation equals ln(sum age^-d) (ages in seconds, floor 1 s) on
/// (Related, NOT verified by this test: CAP-259.)
/// random histories; the hybrid score equals the weighted sum; with equal relevance a memory
/// used often and recently outranks one used once long ago, and more decay widens the gap.
#[test]
fn cap265_actr_activation_ranking() {
    let mut r = prng(265);
    let now = 10_000_000_000i64;
    for _ in 0..200 {
        let n = 1 + r(10) as usize;
        let acc: Vec<i64> = (0..n).map(|_| now - r(5_000_000_000) as i64).collect();
        let d = 0.1 + (r(90) as f64) / 100.0;
        let want = acc
            .iter()
            .map(|&t| (((now - t).max(1000)) as f64 / 1000.0).powf(-d))
            .sum::<f64>()
            .ln();
        assert!((actr_activation(now, &acc, d) - want).abs() < 1e-9);
    }
    assert!(actr_activation(now, &[], 0.5).is_infinite());
    let fresh = ActrCandidate {
        id: "fresh".into(),
        bm25_norm: 0.5,
        cosine: 0.5,
        access_ms: vec![now - 60_000, now - 3_600_000, now - 7_200_000],
        confidence: 0.8,
    };
    let stale = ActrCandidate {
        id: "stale".into(),
        bm25_norm: 0.5,
        cosine: 0.5,
        access_ms: vec![now - 180 * 86_400_000],
        confidence: 0.8,
    };
    let never = ActrCandidate {
        id: "never".into(),
        bm25_norm: 0.5,
        cosine: 0.5,
        access_ms: vec![],
        confidence: 0.8,
    };
    let w = ActrWeights::default();
    let ranked = rank_actr(&[stale.clone(), never.clone(), fresh.clone()], now, w);
    assert_eq!(
        ranked.iter().map(|x| x.0.as_str()).collect::<Vec<_>>(),
        vec!["fresh", "stale", "never"]
    );
    let want = w.bm25 * 0.5
        + w.cosine * 0.5
        + w.activation * actr_activation(now, &fresh.access_ms, w.decay)
        + w.confidence * 0.8;
    assert!((ranked[0].1 - want).abs() < 1e-12);
    let gap = |d: f64| {
        let ww = ActrWeights { decay: d, ..w };
        let v = rank_actr(&[stale.clone(), fresh.clone()], now, ww);
        v[0].1 - v[1].1
    };
    assert!(gap(0.8) > gap(0.3));
}

// ---------------------------------------------------------------------------- NexusStore

fn mem(id: &str, session: &str, content: &str) -> EpisodicMemory {
    EpisodicMemory {
        id: id.into(),
        session_id: session.into(),
        entry_type: "fact".into(),
        content: content.into(),
        source_artifact_id: None,
        confidence: 0.9,
        embedding: None,
        created_at: 1,
    }
}
fn node(id: &str, session: &str) -> TaskNode {
    TaskNode {
        id: id.into(),
        session_id: session.into(),
        node_type: "Subgoal".into(),
        status: "active".into(),
        summary: id.into(),
        provenance_id: None,
    }
}

/// CAP-262: session boundaries in NexusStore. A memory id owned by session A cannot be
/// (Related, NOT verified by this test: CAP-1294.)
/// overwritten from session B; session-scoped recall never returns another session's
/// memories (random 3-session corpus vs brute force); task nodes cannot change session and
/// edges cannot join two sessions; SQLite-NX tenants see none of each other's rows.
#[test]
fn cap262_session_and_tenant_boundaries() {
    let store = NexusStore::open_in_memory().unwrap();
    let mut r = prng(262);
    let mut owner: BTreeMap<String, String> = BTreeMap::new();
    for i in 0..90 {
        let s = format!("sess{}", r(3));
        store
            .insert_memory(&mem(&format!("m{i}"), &s, &format!("kiwi fact number {i}")))
            .unwrap();
        owner.insert(format!("m{i}"), s);
    }
    for i in 0..90 {
        let other = format!(
            "sess{}",
            (owner[&format!("m{i}")][4..].parse::<u32>().unwrap() + 1) % 3
        );
        assert!(matches!(
            store.insert_memory(&mem(&format!("m{i}"), &other, "hijack kiwi")),
            Err(StoreError::Validation(_))
        ));
    }
    for s in 0..3 {
        let sess = format!("sess{s}");
        let got = store
            .recall_memories(Some(&sess), "kiwi fact", None, 1_000_000)
            .unwrap();
        assert!(got
            .iter()
            .all(|m| m.memory.session_id == sess && !m.memory.content.contains("hijack")));
        let want = owner.values().filter(|v| **v == sess).count();
        assert_eq!(got.len(), want);
    }
    store.upsert_task_node(&node("a", "s1")).unwrap();
    store.upsert_task_node(&node("b", "s2")).unwrap();
    assert!(store.upsert_task_node(&node("a", "s2")).is_err());
    let e = TaskEdge {
        source_id: "a".into(),
        target_id: "b".into(),
        relation: "depends_on".into(),
    };
    assert!(matches!(
        store.insert_task_edge(&e),
        Err(StoreError::Validation(_))
    ));
    assert!(store.get_session_task_graph("s1").unwrap().1.is_empty());
    let db = SqliteNx::open_in_memory(KEY).unwrap();
    db.record_claim("ta", &claim("x", "p", "o", 0, None), 1)
        .unwrap();
    db.put_doc("ta", "d", "kiwi", None, 0, None, 1).unwrap();
    db.twin_on_save("ta", "src/a.rs", "fn kiwi() {}").unwrap();
    assert!(db.claims_as_of("tb", "x", None, 1, 10).unwrap().is_empty());
    assert!(db
        .hybrid_query(
            "tb",
            &HybridQuery {
                text: "kiwi".into(),
                ..Default::default()
            }
        )
        .unwrap()
        .hits
        .is_empty());
    assert!(db.twin_query("tb", "kiwi").unwrap().definitions.is_empty());
    assert_eq!(
        db.sandboxed_select("tb", "SELECT count(*) FROM claims", &[], 1)
            .unwrap()
            .rows[0][0],
        json!(0)
    );
}

/// CAP-268: task-graph cycle prevention. Inserting random `depends_on` edges, the store
/// refuses an edge exactly when the reference graph says it would close a cycle (target
/// already reaches source, or a self-loop), so the stored graph is always a DAG; other
/// relations are not restricted.
#[test]
fn cap268_depends_on_cycles_refused() {
    let store = NexusStore::open_in_memory().unwrap();
    let n = 25usize;
    for i in 0..n {
        store
            .upsert_task_node(&node(&format!("n{i}"), "s"))
            .unwrap();
    }
    let mut adj: Vec<BTreeSet<usize>> = vec![BTreeSet::new(); n];
    let reaches = |adj: &Vec<BTreeSet<usize>>, from: usize, to: usize| {
        let mut seen = BTreeSet::from([from]);
        let mut st = vec![from];
        while let Some(u) = st.pop() {
            if u == to {
                return true;
            }
            for &v in &adj[u] {
                if seen.insert(v) {
                    st.push(v);
                }
            }
        }
        false
    };
    let mut r = prng(268);
    let (mut refused, mut accepted) = (0, 0);
    for _ in 0..400 {
        let (a, b) = (r(n as u64) as usize, r(n as u64) as usize);
        let e = TaskEdge {
            source_id: format!("n{a}"),
            target_id: format!("n{b}"),
            relation: "depends_on".into(),
        };
        let would_cycle = reaches(&adj, b, a);
        match store.insert_task_edge(&e) {
            Ok(()) => {
                assert!(!would_cycle, "cycle accepted n{a} -> n{b}");
                adj[a].insert(b);
                accepted += 1;
            }
            Err(StoreError::Validation(_)) => {
                assert!(would_cycle, "acyclic edge refused n{a} -> n{b}");
                refused += 1;
            }
            Err(other) => panic!("{other}"),
        }
    }
    assert!(
        refused > 10 && accepted > 10,
        "refused {refused} accepted {accepted}"
    );
    let back = TaskEdge {
        source_id: "n1".into(),
        target_id: "n0".into(),
        relation: "derived_from".into(),
    };
    store.insert_task_edge(&back).unwrap();
    let fwd = TaskEdge {
        source_id: "n0".into(),
        target_id: "n1".into(),
        relation: "derived_from".into(),
    };
    store.insert_task_edge(&fwd).unwrap();
}

// ---------------------------------------------------------------------------- page codec

/// Page codec (AES-256-GCM per SQLite page) round trip and tamper refusal.
/// (Related, NOT verified by this test: CAP-280, CAP-028. CAP-280 also promises OS keychain /
/// TPM key sealing, which is not built; listed as a PC check.)
/// An exported database reopens with identical query results; a flipped byte, swapped pages,
/// a dropped page, a wrong key or an edited header are all refused; two exports differ
/// (fresh nonces) and no plaintext page is visible in the blob.
#[test]
fn page_codec_round_trip_and_tamper() {
    let db = SqliteNx::open_in_memory(KEY).unwrap();
    for i in 0..300 {
        db.record_claim(
            "t",
            &claim(&format!("s{i}"), "p", &"secret-object ".repeat(20), 0, None),
            10 + i,
        )
        .unwrap();
    }
    let k = [7u8; 32];
    let id = [9u8; 16];
    let blob = db.export_encrypted(&k, &id).unwrap();
    let blob2 = db.export_encrypted(&k, &id).unwrap();
    assert_ne!(blob, blob2);
    assert!(!blob.windows(14).any(|w| w == b"secret-object "));
    let re = SqliteNx::open_encrypted(&blob, &k, KEY).unwrap();
    assert_eq!(
        re.claims_as_of("t", "s42", None, 1, 1000).unwrap(),
        db.claims_as_of("t", "s42", None, 1, 1000).unwrap()
    );
    assert!(re.verify_chain("t").unwrap().broken.is_empty());
    let ps = u32::from_le_bytes(blob[6..10].try_into().unwrap()) as usize;
    let rec = 12 + ps + 16;
    let mut flip = blob.clone();
    flip[30 + rec + 40] ^= 1;
    assert!(decrypt_image(&flip, &k).is_err());
    let mut swap = blob.clone();
    let (p1, p2) = (
        blob[30 + rec..30 + 2 * rec].to_vec(),
        blob[30 + 2 * rec..30 + 3 * rec].to_vec(),
    );
    swap[30 + rec..30 + 2 * rec].copy_from_slice(&p2);
    swap[30 + 2 * rec..30 + 3 * rec].copy_from_slice(&p1);
    assert!(decrypt_image(&swap, &k).is_err());
    assert!(decrypt_image(&blob[..blob.len() - rec], &k).is_err());
    assert!(decrypt_image(&blob, &[8u8; 32]).is_err());
    let mut hdr = blob.clone();
    hdr[14] ^= 1;
    assert!(decrypt_image(&hdr, &k).is_err());
    assert!(encrypt_image(b"not sqlite", &k, &id).is_err());
}
