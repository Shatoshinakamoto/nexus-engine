// =============================================================================
// File: crates/nexus-store/tests/fourth_mode_vii_more_caps.rs
// @security NIST SP 800-53 SI-10 / SI-12 / AC-3 / SC-28, NIST SSDF PW.8, OWASP ASVS L2 V5,
//           CWE-20 / CWE-89 / CWE-338 / CWE-400 / CWE-639
// Purpose: Fourth Model Mode Domain VII contract tests, part 2 (2026-12-08): latent cursors,
//          zero-BLOB existence check, SQL-injection immunity, materialized views + learned
//          indexes, versioned embedders, entity resolution, idle compaction and differential
//          privacy budgets. Each test names the CAP ids it verifies on its FIRST doc line
//          (read by scripts/fourth_mode_cap_evidence.py) and checks against an independent
//          reference (brute force, closed-form statistics, the SQLite query planner, a source scan).
// Run:     cargo test -p nexus-store --features sqlite-nx --test fourth_mode_vii_more_caps
// Inputs:  synthetic data, private temp files (removed by guards).
// Dependencies: crate under test, rusqlite (second connection), serde_json, sha2.
// =============================================================================
#![cfg(feature = "sqlite-nx")]

use nexus_store::sqlite_nx::cursor::{CursorCatalog, CursorTemplate, SlotType};
use nexus_store::sqlite_nx::dp::DpAggregate;
use nexus_store::sqlite_nx::embed::{Embedder, EmbedderChain, HashEmbedder, TernaryMicroEmbedder};
use nexus_store::sqlite_nx::ledger::ClaimInput;
use nexus_store::sqlite_nx::maint::IdleGovernor;
use nexus_store::sqlite_nx::twin::TwinFile;
use nexus_store::sqlite_nx::SqliteNx;
use nexus_store::{cosine_similarity, Artifact, EpisodicMemory, NexusStore, StoreError};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::Instant;

const KEY: &[u8] = b"fmv-test-seal-key-0123456789abcdef";

/// Private temp database path, removed (with -wal/-shm) by the guard.
struct TempDb(PathBuf);
impl TempDb {
    fn new(tag: &str) -> Self {
        let t = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
        let h = hex::encode(&Sha256::digest(format!("{tag}{t}{:?}", std::thread::current().id()))[..8]);
        Self(std::env::temp_dir().join(format!("nxvii-{tag}-{h}.db")))
    }
}
impl Drop for TempDb {
    fn drop(&mut self) {
        for ext in ["", "-wal", "-shm"] {
            let _ = std::fs::remove_file(format!("{}{ext}", self.0.display()));
        }
    }
}

fn claim(s: &str, p: &str, o: &str, from: i64) -> ClaimInput {
    ClaimInput { subject: s.into(), predicate: p.into(), object: o.into(), valid_from: from, valid_until: None, span: None }
}

fn unit(v: &[f32]) -> Vec<f32> {
    let n = v.iter().map(|x| x * x).sum::<f32>().sqrt();
    v.iter().map(|x| x / n).collect()
}

/// CAP-241: model-native latent database cursors (H_state_delta bound directly to parameterized prepared statements).
/// A state patch (the runtime's `H_state_delta` map) names a template and typed slots, or carries a
/// hidden-state vector that binds to the nearest template by cosine; the engine returns typed row pages of
/// at most N rows with a Concept Map and a continuation offset, and walking the pages yields exactly the
/// rows a brute-force filter over the inserted claims gives. Missing/unknown/mistyped slots, a hidden
/// state far from every template, and a template that writes are all refused.
#[test]
fn cap241_latent_database_cursors() {
    let db = SqliteNx::open_in_memory(KEY).unwrap();
    let mut truth = Vec::new();
    for i in 0..23 {
        let subj = if i % 2 == 0 { "svc-a" } else { "svc-b" };
        let obj = format!("v{i:02}");
        db.record_claim("t1", &claim(subj, "version", &obj, 1_000 + i), 5_000 + i).unwrap();
        if subj == "svc-a" && i >= 4 {
            truth.push(obj);
        }
    }
    let cat = CursorCatalog::default();
    let key_a = unit(&[1.0, 0.0, 0.2, 0.0]);
    let key_b = unit(&[0.0, 1.0, 0.0, 0.3]);
    cat.register(
        &db,
        "t1",
        CursorTemplate {
            name: "claims_by_subject_since".into(),
            sql: "SELECT object, valid_from FROM claims WHERE subject = ?1 AND valid_from >= ?2 ORDER BY valid_from".into(),
            slots: vec![("subject".into(), SlotType::Text), ("since".into(), SlotType::Int)],
            key: key_a.clone(),
        },
    )
    .unwrap();
    cat.register(
        &db,
        "t1",
        CursorTemplate {
            name: "count_by_subject".into(),
            sql: "SELECT subject, COUNT(*) AS n FROM claims GROUP BY subject ORDER BY subject".into(),
            slots: vec![],
            key: key_b,
        },
    )
    .unwrap();
    // A write template is refused at registration.
    assert!(cat
        .register(&db, "t1", CursorTemplate { name: "evil".into(), sql: "DELETE FROM claims".into(), slots: vec![], key: vec![] })
        .is_err());

    let mut delta: BTreeMap<String, String> = BTreeMap::new();
    delta.insert("db.template".into(), "claims_by_subject_since".into());
    delta.insert("db.slot.subject".into(), "svc-a".into());
    delta.insert("db.slot.since".into(), "1004".into());
    let mut got = Vec::new();
    let mut pages = 0;
    loop {
        let c = cat.open_cursor(&db, "t1", &delta, 3).unwrap();
        assert!(c.rows.len() <= 3);
        assert_eq!(c.columns, vec!["object", "valid_from"]);
        assert_eq!(c.concept_map.row_count, c.rows.len());
        for r in &c.rows {
            assert!(r[1].is_i64(), "typed integer column");
            got.push(r[0].as_str().unwrap().to_string());
        }
        pages += 1;
        match c.next_offset {
            Some(o) => {
                delta.insert("db.offset".into(), o.to_string());
            }
            None => break,
        }
    }
    assert_eq!(got, truth);
    assert_eq!(pages, truth.len().div_ceil(3));

    // Hidden-state binding: a noisy copy of key_a binds to the first template.
    let h: Vec<String> = key_a.iter().enumerate().map(|(i, x)| format!("{}", x + if i == 3 { 0.05 } else { 0.0 })).collect();
    let mut dv = BTreeMap::new();
    dv.insert("db.h".to_string(), h.join(","));
    dv.insert("db.slot.subject".into(), "svc-b".into());
    dv.insert("db.slot.since".into(), "0".into());
    let c = cat.open_cursor(&db, "t1", &dv, 64).unwrap();
    assert_eq!(c.template, "claims_by_subject_since");
    assert!(c.bound_by.starts_with("vector:"));
    assert_eq!(c.rows.len(), 11);
    // Far from every template: nothing runs.
    let mut far = BTreeMap::new();
    far.insert("db.h".to_string(), "-1,-1,0,0".to_string());
    assert!(cat.open_cursor(&db, "t1", &far, 8).is_err());
    // Slot errors.
    let mut bad = delta.clone();
    bad.insert("db.slot.since".into(), "yesterday".into());
    assert!(cat.open_cursor(&db, "t1", &bad, 8).is_err());
    let mut bad = delta.clone();
    bad.insert("db.slot.drop".into(), "x".into());
    assert!(cat.open_cursor(&db, "t1", &bad, 8).is_err());
    let mut bad = delta.clone();
    bad.remove("db.slot.subject");
    assert!(cat.open_cursor(&db, "t1", &bad, 8).is_err());
    // Tenant scoping: another tenant sees nothing.
    delta.remove("db.offset");
    assert!(cat.open_cursor(&db, "t2", &delta, 8).unwrap().rows.is_empty());
}

/// CAP-248: fast zero-BLOB metadata & provenance existence check (NexusStore::artifact_exists).
/// The SQLite planner shows the existence query is answered from the covering index
/// `idx_artifacts_exists` alone (no table row, so no BLOB page, is read); with 1,000 artifacts of
/// 256 KiB each the median check time is measured and asserted under 20 us... in release; under
/// debug the assertion is 200 us and the measured value is printed. TTL rules match get_artifact.
#[test]
fn cap248_zero_blob_existence_check() {
    let tmp = TempDb::new("exists");
    let store = NexusStore::open(&tmp.0).unwrap();
    let blob = vec![7u8; 256 * 1024];
    let now = 1_800_000_000_000i64;
    for i in 0..1_000 {
        store
            .insert_artifact(&Artifact {
                id: format!("{:064x}", i),
                tool_name: "t".into(),
                args_hash: "a".into(),
                raw_payload: blob.clone(),
                byte_size: blob.len(),
                structure_map: "{}".into(),
                created_at: now,
                ttl: if i % 10 == 0 { Some(1_000) } else { None },
            })
            .unwrap();
    }
    let side = rusqlite::Connection::open(&tmp.0).unwrap();
    let plan: Vec<String> = side
        .prepare("EXPLAIN QUERY PLAN SELECT created_at, ttl FROM artifacts INDEXED BY idx_artifacts_exists WHERE id = ?1")
        .unwrap()
        .query_map(["x"], |r| r.get::<_, String>(3))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert!(plan.iter().any(|p| p.contains("USING COVERING INDEX idx_artifacts_exists")), "{plan:?}");
    let mut times = Vec::new();
    for i in 0..1_000 {
        let id = format!("{:064x}", i);
        let t = Instant::now();
        let ok = store.artifact_exists(&id, now + 5_000).unwrap();
        times.push(t.elapsed().as_nanos() as u64);
        assert_eq!(ok, i % 10 != 0, "{i}");
        assert_eq!(ok, store.get_artifact(&id, now + 5_000).unwrap().is_some());
    }
    assert!(!store.artifact_exists("missing", now).unwrap());
    times.sort();
    let median = times[times.len() / 2];
    println!("CAP-248 artifact_exists median {median} ns over 1,000 x 256 KiB artifacts");
    let limit = if cfg!(debug_assertions) { 200_000 } else { 20_000 };
    assert!(median < limit, "median {median} ns");
}

/// CAP-250: parameterized SQL-injection immunity & FTS5 query sanitization (sanitize_fts5_query).
/// Hostile recall queries (FTS5 operators, quotes, NEAR/AND/OR/NOT, column filters, `*`, `--`, `;`,
/// stacked SQL) never error and never change the stored data; a stored row whose text IS an injection
/// payload round-trips byte-exact; and a source scan of every nexus-store module finds no SQL built with
/// format! that lacks a `SECURITY:` justification (all other SQL is literal text with bound parameters).
#[test]
fn cap250_sql_injection_immunity_and_fts5_sanitization() {
    let store = NexusStore::open_in_memory().unwrap();
    let payload = "x'); DROP TABLE episodic_memories; -- \"quoted\" NEAR(a b) col:val *";
    for (i, c) in ["alpha bravo charlie", "delta echo", payload].iter().enumerate() {
        store
            .insert_memory(&EpisodicMemory {
                id: format!("m{i}"),
                session_id: "s".into(),
                entry_type: "summary".into(),
                content: c.to_string(),
                source_artifact_id: None,
                confidence: 1.0,
                embedding: None,
                created_at: 1,
            })
            .unwrap();
    }
    let hostile = [
        "\"", "'", "\"unterminated", "alpha\" OR \"1\"=\"1", "NEAR(alpha bravo, 0)", "alpha AND NOT bravo", "content:alpha",
        "alp*", "-- comment", "; DROP TABLE episodic_memories;", "{alpha bravo}", "^alpha", "alpha + bravo", "OR", "NOT", "*",
        ")", "(((", "x'); DROP TABLE episodic_memories; --", "\u{0}", "",
    ];
    for q in hostile {
        let r = store.recall_memories(Some("s"), q, None, 4_000);
        assert!(r.is_ok(), "query {q:?} errored: {:?}", r.err());
    }
    let r = store.recall_memories(Some("s"), "DROP TABLE episodic_memories", None, 4_000).unwrap();
    let hit = r.iter().find(|m| m.memory.id == "m2").expect("payload row is findable as plain text");
    assert_eq!(hit.memory.content, payload);
    assert_eq!(store.recall_memories(Some("s"), "alpha", None, 4_000).unwrap()[0].memory.id, "m0");

    // Source scan: SQL text built with format! must carry a SECURITY: justification nearby.
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = vec![root.clone()];
    let mut bad = Vec::new();
    let mut checked = 0;
    while let Some(p) = files.pop() {
        if p.is_dir() {
            for e in std::fs::read_dir(&p).unwrap() {
                files.push(e.unwrap().path());
            }
            continue;
        }
        if p.extension().and_then(|e| e.to_str()) != Some("rs") {
            continue;
        }
        let text = std::fs::read_to_string(&p).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        for (i, l) in lines.iter().enumerate() {
            let Some(pos) = l.find("format!(") else { continue };
            let lit = &l[pos..];
            let joined = format!("{lit} {}", lines.get(i + 1).copied().unwrap_or(""));
            let sql = ["SELECT ", "INSERT ", "UPDATE ", "DELETE ", "CREATE ", "DROP ", "PRAGMA ", "EXPLAIN ", "SAVEPOINT ", "RELEASE ", "ROLLBACK "]
                .iter()
                .any(|k| joined.contains(k));
            if !sql {
                continue;
            }
            checked += 1;
            let ctx = lines[i.saturating_sub(5)..=i].join("\n");
            if !ctx.contains("SECURITY") {
                bad.push(format!("{}:{}", p.display(), i + 1));
            }
        }
    }
    assert!(checked >= 10, "scan found only {checked} format!-built SQL sites");
    assert!(bad.is_empty(), "format!-built SQL without SECURITY justification: {bad:?}");
}

/// CAP-254: semantic materialized views & learned index triggers in SQLite-NX.
/// A view keyed by (canonical query hash, Merkle root of its source files, ACL scope) is computed once
/// and then served from the cache (whitespace/case variants of the query hit too); another ACL scope
/// never sees it; editing an UNRELATED file keeps it; editing one of ITS source files drops it at once
/// (trigger) and the next call recomputes. Reporting the same filter column 8 times creates an index and
/// the SQLite planner switches that query from the subject index to the learned index.
#[test]
fn cap254_materialized_views_and_learned_indexes() {
    let db = SqliteNx::open_in_memory(KEY).unwrap();
    let f = |p: &str, c: &str| TwinFile { path: p.into(), content: c.into() };
    db.twin_sync("t", &[f("src/a.rs", "pub fn a() {}"), f("src/b.rs", "pub fn b() {}"), f("src/other.rs", "pub fn o() {}")], false).unwrap();
    let deps = vec!["src/a.rs".to_string(), "src/b.rs".to_string()];
    let mut runs = 0;
    let mut get = |q: &str, acl: &str, db: &SqliteNx| {
        db.matview_get_or_compute("t", q, acl, &deps, 1, || {
            runs += 1;
            Ok(json!({"summary": "a calls nothing", "run": runs}))
        })
        .unwrap()
    };
    let v1 = get("summarize   module A", "team", &db);
    assert!(!v1.hit);
    let v2 = get("SUMMARIZE module a", "team", &db);
    assert!(v2.hit && v2.value == v1.value);
    let v3 = get("summarize module a", "guest", &db);
    assert!(!v3.hit, "other ACL scope must not share the view");
    // Unrelated file edit keeps the view.
    db.twin_on_save("t", "src/other.rs", "pub fn o() { let _ = 1; }").unwrap();
    assert!(get("summarize module a", "team", &db).hit);
    // A dependency edit drops it (trigger) and forces a recompute.
    let before = db.matview_count("t").unwrap();
    db.twin_on_save("t", "src/b.rs", "pub fn b() { a(); }").unwrap();
    assert!(db.matview_count("t").unwrap() < before);
    let v4 = get("summarize module a", "team", &db);
    assert!(!v4.hit && v4.source_root != v1.source_root);
    assert!(get("summarize module a", "team", &db).hit);

    // Learned index.
    for i in 0..50 {
        db.record_claim("t", &claim(&format!("s{i}"), "p", &format!("o{}", i % 7), 1), 2).unwrap();
    }
    let q = "SELECT id FROM nx_claims WHERE tenant = ?1 AND object = ?2";
    let plan0 = db.query_plan(q).unwrap().join(" | ");
    assert!(!plan0.contains("nx_learned_"), "{plan0}");
    let mut learned = None;
    for _ in 0..8 {
        if let Some(n) = db.observe_filter("t", "nx_claims", "object").unwrap() {
            learned = Some(n);
        }
    }
    assert_eq!(learned.as_deref(), Some("nx_learned_nx_claims_object"));
    let plan1 = db.query_plan(q).unwrap().join(" | ");
    assert!(plan1.contains("nx_learned_nx_claims_object"), "{plan1}");
    assert!(db.observe_filter("t", "sqlite_master", "name").is_err());
    assert!(db.observe_filter("t", "nx_claims", "object; DROP TABLE nx_claims").is_err());
}

/// CAP-259: deterministic hash-embedding fallback + pluggable 1.58-bit neural micro-embedder, vectors versioned by embedding_model_id.
/// The ternary MLP's packed weights take 2 bits per parameter and round-trip exactly; its output is
/// deterministic, unit-length and matches an independent float re-implementation; its model id is the
/// weight hash (new weights = new id). Searches only compare vectors of the same model id and report the
/// rest as stale; re-embedding converts them; a failing primary falls back to the hash embedder and the
/// stored vector carries the fallback's id; corrupted .nxte blobs are refused.
#[test]
fn cap259_versioned_embedders_with_fallback() {
    let (i, h, o) = (256usize, 32usize, 16usize);
    let mut r = 0x1234_5678_9abc_def0u64;
    let mut next = || {
        r ^= r << 13;
        r ^= r >> 7;
        r ^= r << 17;
        (r % 3) as i8 - 1
    };
    let w1: Vec<i8> = (0..i * h).map(|_| next()).collect();
    let w2: Vec<i8> = (0..h * o).map(|_| next()).collect();
    let blob = TernaryMicroEmbedder::to_nxte(i, h, o, &w1, &w2, 0.5, 0.25);
    let m = TernaryMicroEmbedder::from_nxte(&blob).unwrap();
    assert_eq!(m.packed_bytes(), (i * h).div_ceil(4) + (h * o).div_ceil(4));
    assert_eq!(blob.len(), 25 + m.packed_bytes());
    assert_eq!(m.dims(), o);
    let text = "NexusStore artifact_exists covering index";
    let a = m.embed(text).unwrap();
    assert_eq!(a, m.embed(text).unwrap());
    assert!((a.iter().map(|x| x * x).sum::<f32>() - 1.0).abs() < 1e-4);
    // Independent float reference of the same network.
    let mut feat = vec![0f32; i];
    let lower: Vec<char> = text.to_lowercase().chars().collect();
    for w in lower.windows(3) {
        let s: String = w.iter().collect();
        let d = Sha256::digest(s.as_bytes());
        feat[(u32::from_le_bytes([d[0], d[1], d[2], d[3]]) as usize) % i] += 1.0;
    }
    let hid: Vec<f32> = (0..h).map(|j| ((0..i).map(|k| feat[k] * w1[k * h + j] as f32).sum::<f32>() * 0.5).max(0.0)).collect();
    let out: Vec<f32> = (0..o).map(|k| (0..h).map(|j| hid[j] * w2[j * o + k] as f32).sum::<f32>() * 0.25).collect();
    let refv = unit(&out);
    for (x, y) in a.iter().zip(&refv) {
        assert!((x - y).abs() < 1e-5);
    }
    // New weights, new id.
    let mut w1b = w1.clone();
    w1b[0] = if w1b[0] == 1 { 0 } else { 1 };
    let m2 = TernaryMicroEmbedder::from_nxte(&TernaryMicroEmbedder::to_nxte(i, h, o, &w1b, &w2, 0.5, 0.25)).unwrap();
    assert_ne!(m.model_id(), m2.model_id());
    // Corrupt blobs.
    assert!(TernaryMicroEmbedder::from_nxte(&blob[..blob.len() - 1]).is_err());
    let mut bad = blob.clone();
    bad[0] = b'X';
    assert!(TernaryMicroEmbedder::from_nxte(&bad).is_err());
    let mut bad = blob.clone();
    bad[30] = 0xFF; // code 3 is invalid
    assert!(TernaryMicroEmbedder::from_nxte(&bad).is_err());
    let mut huge = blob.clone();
    huge[5..9].copy_from_slice(&u32::MAX.to_le_bytes());
    assert!(TernaryMicroEmbedder::from_nxte(&huge).is_err());

    // Versioned store.
    let db = SqliteNx::open_in_memory(KEY).unwrap();
    let hash = HashEmbedder { dims: 64 };
    for (k, t) in [("k1", "vector cosine search"), ("k2", "bitemporal ledger claims"), ("k3", "vector search index")] {
        db.put_vector("t", k, &hash, t).unwrap();
    }
    db.put_vector("t", "k4", &m, "vector cosine search engine").unwrap();
    let s = db.nearest_vectors("t", &hash, "vector cosine", 3).unwrap();
    assert_eq!(s.stale, 1);
    assert_eq!(s.hits.len(), 3);
    assert_eq!(s.hits[0].0, "k1");
    let s = db.nearest_vectors("t", &m, "vector cosine", 3).unwrap();
    assert_eq!((s.hits.len(), s.stale), (1, 3));
    assert_eq!(db.reembed_stale("t", &m).unwrap(), 3);
    assert_eq!(db.nearest_vectors("t", &m, "vector cosine", 10).unwrap().stale, 0);

    // Fallback chain.
    struct Broken;
    impl Embedder for Broken {
        fn model_id(&self) -> String {
            "broken-v1".into()
        }
        fn dims(&self) -> usize {
            64
        }
        fn embed(&self, _: &str) -> Result<Vec<f32>, StoreError> {
            Err(StoreError::Validation("offline".into()))
        }
    }
    let chain = EmbedderChain { primary: Some(Box::new(Broken)), fallback: hash };
    let (v, id) = chain.embed("offline text");
    assert_eq!(id, "nx-hash-trigram-v1/64");
    assert!(cosine_similarity(&v, &hash.embed("offline text").unwrap()) > 0.9999);
    let chain2 = EmbedderChain { primary: Some(Box::new(m.clone())), fallback: hash };
    assert_eq!(chain2.embed("x y z").1, m.model_id());
}

/// CAP-264: automatic entity resolution & canonical alias merging in the Engram graph.
/// "NexusStore", "nexus_store", "nexus-store" and "crates/nexus-store/src/lib.rs" resolve to ONE canonical
/// entity with four alias rows; "NexusProxy" and "NexusStoreError" stay separate entities (same block,
/// embedding below threshold); a source file the code twin knows (`src/db.rs` defining `struct
/// NexusStore`) joins by AST symbol resolution; tenants never merge; a wrong merge can be split.
#[test]
fn cap264_entity_resolution_and_alias_merging() {
    let db = SqliteNx::open_in_memory(KEY).unwrap();
    let a = db.resolve_entity("t", "NexusStore").unwrap();
    assert_eq!(a.method, "canonical");
    for n in ["nexus_store", "nexus-store", "crates/nexus-store/src/lib.rs"] {
        let r = db.resolve_entity("t", n).unwrap();
        assert_eq!(r.entity_id, a.entity_id, "{n}");
        assert_eq!(r.method, "lexical+embedding");
        assert!(r.cosine >= 0.95);
    }
    assert_eq!(db.resolve_entity("t", "nexus_store").unwrap().method, "existing-alias");
    for other in ["NexusProxy", "NexusStoreError", "store"] {
        assert_ne!(db.resolve_entity("t", other).unwrap().entity_id, a.entity_id, "{other}");
    }
    db.twin_sync("t", &[TwinFile { path: "src/db.rs".into(), content: "pub struct NexusStore { x: u32 }".into() }], false).unwrap();
    let r = db.resolve_entity("t", "src/db.rs").unwrap();
    assert_eq!((r.entity_id.as_str(), r.method.as_str()), (a.entity_id.as_str(), "ast-symbol"));
    let aliases = db.entity_aliases("t", &a.entity_id).unwrap();
    let names: Vec<&str> = aliases.iter().map(|x| x.0.as_str()).collect();
    assert_eq!(names, vec!["NexusStore", "crates/nexus-store/src/lib.rs", "nexus-store", "nexus_store", "src/db.rs"]);
    // Tenant isolation.
    assert_ne!(db.resolve_entity("u", "nexus_store").unwrap().entity_id, a.entity_id);
    // Split a merge.
    let new_id = db.split_alias("t", "src/db.rs").unwrap();
    assert_ne!(new_id, a.entity_id);
    assert_eq!(db.entity_aliases("t", &a.entity_id).unwrap().len(), 4);
    assert!(db.resolve_entity("t", &"x".repeat(600)).is_err());
}

/// CAP-266: automatic dead-artifact & orphan-node compaction (VACUUM & WAL checkpoint governor).
/// After many writes and deletes the WAL file is several MB; an idle governor refuses to run during a
/// turn or before the idle time; once allowed, one pass removes exactly the orphan edges, orphan twin
/// rows and uncited source blobs a brute-force check finds, truncates the WAL to 0 bytes and hands free
/// pages back (freelist shrinks, file shrinks), while live rows stay intact.
#[test]
fn cap266_compaction_and_wal_checkpoint_governor() {
    let tmp = TempDb::new("compact");
    let db = SqliteNx::open(&tmp.0, KEY).unwrap();
    let big = "lorem ipsum dolor sit amet ".repeat(400);
    for i in 0..300 {
        db.put_source("t", &format!("src{i}"), big.as_bytes()).unwrap();
    }
    let c1 = db.record_claim("t", &claim("a", "b", "c", 1), 2).unwrap();
    let c2 = db.record_claim("t", &claim("a", "b", "d", 1), 2).unwrap();
    db.link_claims("t", c1, c2, "contradicts", 3).unwrap();
    // Twin rows for a file, then drop the file row behind the engine's back: those rows are orphans.
    db.twin_sync("t", &[TwinFile { path: "src/x.rs".into(), content: "fn a() { b(); } fn b() {}".into() }], false).unwrap();
    let side = rusqlite::Connection::open(&tmp.0).unwrap();
    side.execute("DELETE FROM nx_twin_files WHERE path = 'src/x.rs'", []).unwrap();
    let orphan_twin: i64 = ["nx_twin_ast", "nx_twin_symbols", "nx_twin_calls", "nx_twin_taint"]
        .iter()
        .map(|t| side.query_row(&format!("SELECT COUNT(*) FROM {t} WHERE path = 'src/x.rs'"), [], |r| r.get::<_, i64>(0)).unwrap())
        .sum();
    assert!(orphan_twin > 0);
    side.execute("INSERT INTO nx_doc_edges(tenant, src, dst, relation) VALUES ('t','gone1','gone2','links')", []).unwrap();
    drop(side);
    let wal = db.wal_bytes();
    assert!(wal > 1 << 20, "wal {wal}");
    let gov = IdleGovernor { min_idle_ms: 2_000, min_wal_bytes: 1 << 20, min_interval_ms: 60_000 };
    assert!(!gov.should_compact(10_000, 9_500, 0, wal, false), "not idle long enough");
    assert!(!gov.should_compact(10_000, 1_000, 0, wal, true), "turn in progress");
    assert!(!gov.should_compact(100_000, 1_000, 90_000, wal, false), "ran recently");
    assert!(!gov.should_compact(100_000, 1_000, 0, 1_000, false), "wal small");
    assert!(gov.should_compact(100_000, 1_000, 0, wal, false));
    let size0 = std::fs::metadata(&tmp.0).unwrap().len();
    let r = db.compact_idle("t", 100_000).unwrap();
    assert_eq!(r.auto_vacuum, 2);
    assert_eq!(r.orphan_doc_edges, 1);
    assert_eq!(r.orphan_claim_edges, 0);
    assert_eq!(r.orphan_twin_rows as i64, orphan_twin);
    assert_eq!(r.dead_sources, 300);
    assert_eq!(r.checkpoint_busy, 0);
    assert_eq!(r.wal_bytes_after, 0);
    assert!(r.freelist_before > 100 && r.freelist_after == 0, "{r:?}");
    let size1 = std::fs::metadata(&tmp.0).unwrap().len();
    assert!(size1 < size0, "file {size0} -> {size1}");
    // Live rows intact.
    assert_eq!(db.claims_as_of("t", "a", Some("b"), 1, 10).unwrap().len(), 2);
    assert!(db.verify_chain("t").unwrap().broken.is_empty());
}

/// CAP-270: differential privacy query budget tracker on sensitive database tables.
/// Noisy COUNT/SUM answers are unbiased with the Laplace spread sensitivity/epsilon (mean and mean absolute
/// deviation checked over 400 draws against the closed form); each answer charges epsilon to the
/// session; the query that would pass the ceiling is refused and charges nothing; budgets are per
/// session and survive reopening the file (no averaging attack by reconnecting); raw rows of a
/// restricted table are unreachable through the SQL sandbox; bad columns are refused.
#[test]
fn cap270_differential_privacy_budget_tracker() {
    let tmp = TempDb::new("dp");
    {
        let db = SqliteNx::open(&tmp.0, KEY).unwrap();
        for i in 0..40 {
            db.record_claim("t", &claim(&format!("patient{i}"), "age", &format!("{}", 20 + i), 1_000 + i as i64), 5).unwrap();
        }
        // Sandbox can read claims before restriction...
        assert!(db.sandboxed_select("t", "SELECT subject FROM claims", &[], 5).is_ok());
        db.dp_register_table("t", "nx_claims", 1_000.0).unwrap();
        // ...and not after.
        assert!(db.sandboxed_select("t", "SELECT subject FROM claims", &[], 5).is_err());
        // Statistics of the noise (COUNT, sensitivity 1, epsilon 1 -> b = 1).
        let n = 400;
        let mut vals = Vec::new();
        for _ in 0..n {
            let a = db.dp_query("t", "stats", "nx_claims", &DpAggregate::Count, None, 1.0).unwrap();
            assert_eq!(a.scale, 1.0);
            vals.push(a.value - 40.0);
        }
        let mean = vals.iter().sum::<f64>() / n as f64;
        let mad = vals.iter().map(|v| v.abs()).sum::<f64>() / n as f64;
        // Laplace(0,1): mean 0 (sd of the sample mean = sqrt(2/400) ~ 0.071), E|X| = 1 (sd ~ 0.05).
        assert!(mean.abs() < 0.4, "mean {mean}");
        assert!((mad - 1.0).abs() < 0.3, "mad {mad}");
        assert!(vals.iter().any(|v| v.abs() > 1e-9), "noise must not be zero");
        // Clamped SUM with a filter.
        let s = db
            .dp_query("t", "stats", "nx_claims", &DpAggregate::Sum { column: "valid_from".into(), lo: 0.0, hi: 2_000.0 }, Some(("predicate", json!("age"))), 5.0)
            .unwrap();
        assert_eq!(s.scale, 400.0);
        assert!(s.spent > 400.0);
    }
    // Small budget on a second tenant to test refusal + persistence.
    {
        let db = SqliteNx::open(&tmp.0, KEY).unwrap();
        for i in 0..5 {
            db.record_claim("u", &claim(&format!("p{i}"), "x", "y", 1), 2).unwrap();
        }
        db.dp_register_table("u", "nx_claims", 1.0).unwrap();
        for _ in 0..4 {
            db.dp_query("u", "attacker", "nx_claims", &DpAggregate::Count, None, 0.25).unwrap();
        }
        let e = db.dp_query("u", "attacker", "nx_claims", &DpAggregate::Count, None, 0.25).unwrap_err();
        assert!(e.to_string().contains("budget"), "{e}");
        assert_eq!(db.dp_spent("u", "attacker", "nx_claims").unwrap(), (1.0, 4));
        // Another session has its own budget.
        assert!(db.dp_query("u", "other", "nx_claims", &DpAggregate::Count, None, 0.5).is_ok());
        assert!(db.dp_query("u", "x", "nx_claims", &DpAggregate::Count, Some(("subject; --", Value::Null)), 0.1).is_err());
        assert!(db.dp_query("u", "x", "nx_docs", &DpAggregate::Count, None, 0.1).is_err());
        assert!(db.dp_query("u", "x", "nx_claims", &DpAggregate::Count, None, 0.0).is_err());
    }
    let db = SqliteNx::open(&tmp.0, KEY).unwrap();
    assert!(db.dp_query("u", "attacker", "nx_claims", &DpAggregate::Count, None, 0.01).is_err(), "budget must survive reopen");
}
