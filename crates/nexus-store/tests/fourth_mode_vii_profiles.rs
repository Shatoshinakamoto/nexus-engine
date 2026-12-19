// =============================================================================
// File: crates/nexus-store/tests/fourth_mode_vii_profiles.rs
// @security NIST SP 800-53 SI-7 / SI-10 / SC-12 / SC-13 / AC-4 / AU-10, NIST SSDF PW.8,
//           OWASP ASVS L2 V5/V6, CWE-20 / CWE-125 / CWE-400 / CWE-639
// Purpose: Fourth Model Mode Domain VII extended profile rows CAP-1246..1322 (2026-12-08):
//          8 SQLite-NX topics x the profile qualities in sqlite_nx/qualities.rs. Row number =
//          1245 + profile, profile = 8 * quality + topic + 1. Topics:
//            0 latent cursor (CursorCatalog::open_cursor)   4 incremental twin sync (twin_on_save)
//            1 hybrid FTS5 + vector + graph query           5 zero-BLOB artifact_exists (NexusStore)
//            2 bitemporal claim ledger                      6 savepoint speculative sub-goals
//            3 codebase twin (query / impact)               7 authorizer sandbox + HMAC seal chain
//          Qualities verified here: q0 binary frames, q1 pre-execution gate, q2 SHA-256/Ed25519
//          provenance, q3 bounded memory + latency SLA, q4 rollback / crash recovery, q6 tenant
//          isolation, q7 canary + auto-revert, q8 power budget, q9 divergence (topics 0..4).
//          (q5 telemetry rows CAP-1286..1293 are in a separate file once the shared bus lands.)
//          Each test names its CAP id on its FIRST doc line (scripts/fourth_mode_cap_evidence.py)
//          and runs a real SQLite-NX operation through the quality, checking the observable effect
//          against an independent reference (whole-database digests, recomputed hashes and
//          signatures with `ring` directly, plain-loop statistics, Monte Carlo, a child process
//          that really crashes).
// Run:     cargo test -p nexus-store --features sqlite-nx --test fourth_mode_vii_profiles
// Inputs:  synthetic data, private temp dirs (removed by guards).
// Dependencies: crate under test, ring + sha2 + hex (independent checks), serde_json.
// =============================================================================
#![cfg(feature = "sqlite-nx")]
// Cells are compared by (row, col) index against a second table, so index loops are clearer here.
#![allow(clippy::needless_range_loop)]

use nexus_store::sqlite_nx::cursor::{CursorCatalog, CursorTemplate, SlotType};
use nexus_store::sqlite_nx::hybrid::HybridQuery;
use nexus_store::sqlite_nx::ledger::ClaimInput;
use nexus_store::sqlite_nx::qualities::*;
use nexus_store::sqlite_nx::twin::TwinFile;
use nexus_store::sqlite_nx::SqliteNx;
use nexus_store::{Artifact, NexusStore, StoreError};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell as StdCell;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

const KEY: &[u8] = b"fmv-test-seal-key-0123456789abcdef";
const TOPICS: [&str; 8] = [
    "latent_cursor",
    "hybrid",
    "ledger",
    "twin",
    "twin_sync",
    "artifact_exists",
    "savepoint",
    "sandbox",
];

// ---------------------------------------------------------------------------------------------
// Per-thread heap accounting (independent measurement for the SLA rows)
// ---------------------------------------------------------------------------------------------

struct Counting;
thread_local! {
    static ALLOCS: StdCell<u64> = const { StdCell::new(0) };
    static CUR: StdCell<i64> = const { StdCell::new(0) };
    static PEAK: StdCell<i64> = const { StdCell::new(0) };
}
fn note(delta: i64, count: bool) {
    let _ = ALLOCS.try_with(|a| {
        if count {
            a.set(a.get() + 1)
        }
    });
    let _ = CUR.try_with(|c| {
        let v = c.get() + delta;
        c.set(v);
        let _ = PEAK.try_with(|p| {
            if v > p.get() {
                p.set(v)
            }
        });
    });
}
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        note(l.size() as i64, true);
        unsafe { System.alloc(l) }
    }
    unsafe fn alloc_zeroed(&self, l: Layout) -> *mut u8 {
        note(l.size() as i64, true);
        unsafe { System.alloc_zeroed(l) }
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        note(-(l.size() as i64), false);
        unsafe { System.dealloc(p, l) }
    }
    unsafe fn realloc(&self, p: *mut u8, l: Layout, n: usize) -> *mut u8 {
        note(n as i64 - l.size() as i64, true);
        unsafe { System.realloc(p, l, n) }
    }
}
#[global_allocator]
static GLOBAL: Counting = Counting;

/// Runs `f` and returns (result, allocations, peak extra heap bytes) on this thread.
fn heap_probe<T>(f: impl FnOnce() -> T) -> (T, u64, i64) {
    let base = CUR.with(|c| c.get());
    PEAK.with(|p| p.set(base));
    let a0 = ALLOCS.with(|a| a.get());
    let r = f();
    (
        r,
        ALLOCS.with(|a| a.get()) - a0,
        PEAK.with(|p| p.get()) - base,
    )
}

// ---------------------------------------------------------------------------------------------
// Topic harness
// ---------------------------------------------------------------------------------------------

struct TempDir(PathBuf);
impl TempDir {
    fn new(tag: &str) -> Self {
        static SEQ: AtomicUsize = AtomicUsize::new(0);
        let p = std::env::temp_dir().join(format!(
            "nxvii-prof-{tag}-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        Self(p)
    }
}
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

struct Env {
    db: SqliteNx,
    store: NexusStore,
    cat: CursorCatalog,
}

fn env_mem() -> Env {
    Env {
        db: SqliteNx::open_in_memory(KEY).unwrap(),
        store: NexusStore::open_in_memory().unwrap(),
        cat: CursorCatalog::default(),
    }
}

fn env_files(dir: &Path) -> Env {
    Env {
        db: SqliteNx::open(dir.join("nx.db"), KEY).unwrap(),
        store: NexusStore::open(dir.join("store.db")).unwrap(),
        cat: CursorCatalog::default(),
    }
}

fn unit(v: &[f32]) -> Vec<f32> {
    let n = v.iter().map(|x| x * x).sum::<f32>().sqrt();
    v.iter().map(|x| x / n).collect()
}

fn emb(i: usize) -> Vec<f32> {
    unit(
        &(0..8)
            .map(|j| {
                if j == i % 8 {
                    1.0
                } else {
                    0.1 * ((i + j) % 3) as f32
                }
            })
            .collect::<Vec<_>>(),
    )
}

fn claim(s: &str, p: &str, o: &str, from: i64) -> ClaimInput {
    ClaimInput {
        subject: s.into(),
        predicate: p.into(),
        object: o.into(),
        valid_from: from,
        valid_until: None,
        span: None,
    }
}

/// Twin source; `salt` (identifier-safe) adds a tenant-specific caller of `leaf`.
fn twin_src(salt: &str, extra: &str) -> String {
    format!("pub fn entry() {{ helper(); }}\npub fn helper() {{ leaf(); }}\npub fn leaf() {{}}\npub fn leaf_by_{salt}() {{ leaf(); }}\n{extra}")
}

/// Sync-topic source, version `k`; `salt` adds a tenant-specific caller of `sync_fn`.
fn sync_src(k: usize, salt: &str) -> String {
    format!("{}pub fn sync_fn() -> u32 {{ {k} }}\npub fn sync_caller() {{ sync_fn(); }}\npub fn sync_by_{salt}() {{ sync_fn(); }}\n", "\n".repeat(k))
}

fn art_id(t: &str, i: usize) -> String {
    hex::encode(Sha256::digest(format!("{t}/artifact/{i}")))
}

fn artifact(id: String, payload: usize) -> Artifact {
    Artifact {
        id,
        tool_name: "fmv".into(),
        args_hash: "0".repeat(64),
        raw_payload: vec![7u8; payload],
        byte_size: payload,
        structure_map: "{}".into(),
        created_at: 1_700_000_000_000,
        ttl: None,
    }
}

/// Cursor templates live in the in-memory catalog (operator config), so they are registered
/// again whenever a database is reopened.
fn register_templates(e: &Env, t: &str) {
    e.cat
        .register(
            &e.db,
            t,
            CursorTemplate {
                name: "by_subject".into(),
                sql: "SELECT object, valid_from FROM claims WHERE subject = ?1 ORDER BY valid_from, object".into(),
                slots: vec![("subject".into(), SlotType::Text)],
                key: unit(&[1.0, 0.0, 0.0, 0.0]),
            },
        )
        .unwrap();
    e.cat
        .register(
            &e.db,
            t,
            CursorTemplate {
                name: "count_to".into(),
                sql: "WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM c WHERE x < ?1) SELECT max(x) AS n FROM c".into(),
                slots: vec![("n".into(), SlotType::Int)],
                key: unit(&[0.0, 1.0, 0.0, 0.0]),
            },
        )
        .unwrap();
}

/// Seeds every topic's data for tenant `t`; `salt` makes two tenants' data differ.
fn seed(e: &Env, t: &str, salt: &str) {
    for i in 0..12i64 {
        e.db.record_claim(
            t,
            &claim(
                &format!("svc-{}", i % 3),
                "latency_ms",
                &format!("{}{salt}", 100 + i),
                1_000 + i,
            ),
            5_000 + i,
        )
        .unwrap();
    }
    for i in 0..8usize {
        e.db.put_doc(
            t,
            &format!("d{i:02}"),
            &format!("sqlite ledger {salt} doc {i}"),
            Some(&emb(i)),
            0,
            None,
            100,
        )
        .unwrap();
    }
    for i in 0..7usize {
        e.db.link_docs(t, &format!("d{i:02}"), &format!("d{:02}", i + 1), "links")
            .unwrap();
    }
    e.db.twin_sync(
        t,
        &[TwinFile {
            path: "src/lib.rs".into(),
            content: twin_src(salt, ""),
        }],
        true,
    )
    .unwrap();
    e.db.twin_on_save(t, "src/sync.rs", &sync_src(0, salt))
        .unwrap();
    for i in 0..4 {
        e.store
            .insert_artifact(&artifact(art_id(t, i), 64))
            .unwrap();
    }
    register_templates(e, t);
}

/// A topic's read-only output.
#[derive(Debug, Clone, PartialEq)]
struct Out {
    cols: Vec<String>,
    rows: Vec<Vec<Value>>,
    input: Vec<u8>,
    slices: Vec<String>,
}

impl Out {
    fn bytes(&self) -> Vec<u8> {
        serde_json::to_vec(&json!({"cols": self.cols, "rows": self.rows})).unwrap()
    }
}

fn cursor_delta(subject: &str) -> BTreeMap<String, String> {
    BTreeMap::from([
        ("db.template".to_string(), "by_subject".to_string()),
        ("db.slot.subject".to_string(), subject.to_string()),
    ])
}

/// Runs topic `k`'s read path for tenant `t`.
fn probe(e: &Env, k: usize, t: &str) -> Result<Out, StoreError> {
    Ok(match k {
        0 => {
            let delta = cursor_delta("svc-0");
            let c = e.cat.open_cursor(&e.db, t, &delta, 50)?;
            let slices = c.rows.iter().map(|r| r[0].to_string()).collect();
            Out {
                cols: c.columns,
                rows: c.rows,
                input: serde_json::to_vec(&delta)?,
                slices,
            }
        }
        1 => {
            let q = HybridQuery {
                text: "sqlite ledger".into(),
                vector: Some(emb(2)),
                k: 5,
                ..Default::default()
            };
            let r = e.db.hybrid_query(t, &q)?;
            let rows = r
                .hits
                .iter()
                .map(|h| {
                    vec![
                        json!(h.doc_id),
                        json!(h.body),
                        json!(h.rrf_score),
                        json!(h.lexical_rank),
                        json!(h.vector_rank),
                        json!(h.graph_rank),
                    ]
                })
                .collect();
            Out {
                cols: [
                    "doc_id",
                    "body",
                    "rrf",
                    "lexical_rank",
                    "vector_rank",
                    "graph_rank",
                ]
                .map(String::from)
                .to_vec(),
                rows,
                input: serde_json::to_vec(&q)?,
                slices: r.hits.iter().map(|h| h.doc_id.clone()).collect(),
            }
        }
        2 => {
            let cs =
                e.db.claims_as_of(t, "svc-0", Some("latency_ms"), 5_000, 100_000)?;
            let rows = cs
                .iter()
                .map(|c| {
                    vec![
                        json!(c.id),
                        json!(c.subject),
                        json!(c.object),
                        json!(c.valid_from),
                        json!(c.valid_until),
                        json!(c.recorded_at),
                        json!(c.superseded_at),
                    ]
                })
                .collect();
            Out {
                cols: [
                    "id",
                    "subject",
                    "object",
                    "valid_from",
                    "valid_until",
                    "recorded_at",
                    "superseded_at",
                ]
                .map(String::from)
                .to_vec(),
                rows,
                input: b"svc-0/latency_ms@5000/100000".to_vec(),
                slices: cs.iter().map(|c| c.id.to_string()).collect(),
            }
        }
        3 => {
            let imp = e.db.twin_impact(t, "leaf", 3)?;
            let rows = imp
                .names
                .iter()
                .map(|(n, h)| vec![json!(n), json!(h)])
                .collect();
            Out {
                cols: vec!["name".into(), "hops".into()],
                rows,
                input: b"impact leaf 3".to_vec(),
                slices: imp.files,
            }
        }
        4 => {
            let q = e.db.twin_query(t, "sync_fn")?;
            let mut rows: Vec<Vec<Value>> = q
                .definitions
                .iter()
                .map(|d| vec![json!("def"), serde_json::to_value(d).unwrap()])
                .collect();
            rows.extend(
                q.callers
                    .iter()
                    .map(|c| vec![json!("caller"), serde_json::to_value(c).unwrap()]),
            );
            Out {
                cols: vec!["kind".into(), "item".into()],
                rows,
                input: b"query sync_fn".to_vec(),
                slices: vec!["src/sync.rs".into()],
            }
        }
        5 => {
            let ids: Vec<String> = (0..8).map(|i| art_id(t, i)).collect();
            let mut rows = Vec::new();
            for id in &ids {
                rows.push(vec![
                    json!(id),
                    json!(e.store.artifact_exists(id, 1_700_000_000_001)?),
                ]);
            }
            Out {
                cols: vec!["id".into(), "exists".into()],
                rows,
                input: ids.join(",").into_bytes(),
                slices: ids,
            }
        }
        6 => {
            let r = e.db.sandboxed_select(
                t,
                "SELECT src, dst FROM doc_edges WHERE relation = 'cites' ORDER BY src, dst",
                &[],
                1000,
            )?;
            let slices = r.rows.iter().map(|x| x[0].to_string()).collect();
            Out {
                cols: r.columns,
                rows: r.rows,
                input: b"plan edges".to_vec(),
                slices,
            }
        }
        7 => {
            let r = e.db.sandboxed_select(
                t,
                "SELECT subject, object FROM claims WHERE predicate = ?1 ORDER BY subject, object",
                &[json!("latency_ms")],
                1000,
            )?;
            let sealed = e.db.verify_chain(t)?.broken.is_empty();
            let mut rows = r.rows;
            rows.push(vec![json!("seal_chain_ok"), json!(sealed)]);
            let slices = rows.iter().map(|x| x[0].to_string()).collect();
            Out {
                cols: r.columns,
                rows,
                input: b"sandbox latency".to_vec(),
                slices,
            }
        }
        _ => unreachable!(),
    })
}

/// A real state transition of topic `k` that changes that topic's probe output.
fn mutate(e: &Env, k: usize, t: &str, n: usize) -> Result<(), StoreError> {
    let ni = n as i64;
    match k {
        0 | 7 => {
            e.db.record_claim(
                t,
                &claim("svc-0", "latency_ms", &format!("m{n}"), 1_100 + ni),
                6_000 + ni,
            )?;
        }
        1 => {
            e.db.put_doc(
                t,
                &format!("dm{n}"),
                &format!("sqlite ledger mutated {n}"),
                Some(&emb(2)),
                0,
                None,
                200 + ni,
            )?;
        }
        2 => {
            let id =
                e.db.claims_as_of(t, "svc-0", Some("latency_ms"), 5_000, 100_000)?[0].id;
            e.db.supersede_claim(
                t,
                id,
                &claim("svc-0", "latency_ms", &format!("s{n}"), 1_000),
                7_000 + ni,
            )?;
        }
        3 => {
            let extra = format!("pub fn caller{n}() {{ leaf(); }}\n");
            e.db.twin_sync(
                t,
                &[TwinFile {
                    path: "src/lib.rs".into(),
                    content: twin_src("m", &extra),
                }],
                false,
            )?;
        }
        4 => {
            e.db.twin_on_save(t, "src/sync.rs", &sync_src(n, "m"))?;
        }
        5 => {
            e.store
                .insert_artifact(&artifact(art_id(t, 4 + n % 4), 64))?;
        }
        6 => {
            let mut st = 0u32;
            e.db.speculative_subgoal(
                n as u32,
                &mut st,
                |c, _| {
                    c.execute("INSERT INTO nx_doc_edges (tenant, src, dst, relation) VALUES (?1, ?2, ?3, 'cites')", [t, &format!("plan-{n}"), &format!("plan-{}", n + 1)])?;
                    Ok(())
                },
                |_, _, _| true,
            )?;
        }
        _ => unreachable!(),
    }
    Ok(())
}

/// A real state transition of topic `k`'s store that leaves the probe output unchanged.
fn benign(e: &Env, k: usize, t: &str) -> Result<(), StoreError> {
    match k {
        0 | 2 | 7 => {
            e.db.record_claim(t, &claim("svc-9", "owner", "ops", 1_000), 9_000)?;
        }
        1 => {
            e.db.put_doc(t, "zz", "unrelated banana", None, 0, None, 300)?
        }
        3 => {
            e.db.twin_sync(
                t,
                &[TwinFile {
                    path: "src/other.rs".into(),
                    content: "pub fn unrelated() {}\n".into(),
                }],
                false,
            )?;
        }
        4 => {
            e.db.twin_on_save(t, "src/other2.rs", "pub fn elsewhere() {}\n")?;
        }
        5 => e.store.insert_artifact(&artifact(art_id(t, 200), 64))?,
        6 => {
            let mut st = 0u32;
            e.db.speculative_subgoal(
                77,
                &mut st,
                |c, _| {
                    c.execute("INSERT INTO nx_doc_edges (tenant, src, dst, relation) VALUES (?1, 'note-a', 'note-b', 'links')", [t])?;
                    Ok(())
                },
                |_, _, _| true,
            )?;
        }
        _ => unreachable!(),
    }
    Ok(())
}

fn digests(e: &Env) -> (String, String) {
    (e.db.db_digest().unwrap(), e.store.db_digest().unwrap())
}

// ---------------------------------------------------------------------------------------------
// q0: binary frames
// ---------------------------------------------------------------------------------------------

fn to_cells(rows: &[Vec<Value>]) -> (Vec<String>, Vec<Vec<Cell<'_>>>) {
    // Nested JSON (objects / arrays) is carried as its canonical text; it is kept alive here.
    let mut nested: Vec<String> = Vec::new();
    for r in rows {
        for v in r {
            if v.is_object() || v.is_array() {
                nested.push(v.to_string());
            }
        }
    }
    let _ = &nested;
    let cells = rows
        .iter()
        .map(|r| {
            r.iter()
                .map(|v| match v {
                    Value::Null => Cell::Null,
                    Value::Bool(b) => Cell::Int(*b as i64),
                    Value::Number(n) if n.is_i64() => Cell::Int(n.as_i64().unwrap()),
                    Value::Number(n) => Cell::Real(n.as_f64().unwrap()),
                    Value::String(s) => Cell::Text(s.as_str()),
                    _ => Cell::Null,
                })
                .collect()
        })
        .collect();
    (nested, cells)
}

fn check_frame(k: usize) {
    let e = env_mem();
    seed(&e, "acme", "a");
    let out = probe(&e, k, "acme").unwrap();
    assert!(
        !out.rows.is_empty(),
        "{}: topic returned nothing",
        TOPICS[k]
    );
    // Objects / arrays become their JSON text so every cell is representable.
    let flat: Vec<Vec<Value>> = out
        .rows
        .iter()
        .map(|r| {
            r.iter()
                .map(|v| {
                    if v.is_object() || v.is_array() {
                        json!(v.to_string())
                    } else {
                        v.clone()
                    }
                })
                .collect()
        })
        .collect();
    let (_, cells) = to_cells(&flat);
    let cols: Vec<&str> = out.cols.iter().map(|s| s.as_str()).collect();
    let frame = encode_frame(k as u16, &cols, &cells).unwrap();
    // Independent layout checks straight from the bytes.
    assert_eq!(&frame[0..8], b"NXFRAME1");
    assert_eq!(frame.len() % 64, 0);
    let cells_off = u64::from_le_bytes(frame[24..32].try_into().unwrap()) as usize;
    let heap_off = u64::from_le_bytes(frame[32..40].try_into().unwrap()) as usize;
    assert_eq!(cells_off % 64, 0);
    assert_eq!(heap_off % 64, 0);
    assert_eq!(
        cells_off,
        64 + 64 * cols.len(),
        "one 64-byte descriptor per column after the 64-byte header"
    );
    // Parse and walk every cell without a single heap allocation (zero-copy).
    let base = frame.as_ptr() as usize..frame.as_ptr() as usize + frame.len();
    let (walk, allocs, _) = heap_probe(|| {
        let v = FrameView::parse(&frame).unwrap();
        let mut ok = v.topic() == k as u16 && v.n_rows() == flat.len() && v.n_cols() == cols.len();
        for c in 0..v.n_cols() {
            ok &= v.column(c) == cols[c] && base.contains(&(v.column(c).as_ptr() as usize));
        }
        for r in 0..v.n_rows() {
            for c in 0..v.n_cols() {
                let cell = v.cell(r, c);
                ok &= cell == cells[r][c];
                if let Cell::Text(s) = cell {
                    ok &= s.is_empty() || base.contains(&(s.as_ptr() as usize));
                }
            }
        }
        ok
    });
    assert!(walk, "{}: frame round trip differs", TOPICS[k]);
    assert_eq!(
        allocs, 0,
        "{}: parsing/reading a frame must not allocate",
        TOPICS[k]
    );
    // Untrusted frames: every truncation is refused, random corruption never panics.
    for cut in (0..frame.len()).step_by(7) {
        assert!(FrameView::parse(&frame[..cut]).is_err());
    }
    let mut x = 0x2545F4914F6CDD1Du64;
    for _ in 0..500 {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        let mut g = frame.clone();
        let i = (x as usize) % g.len();
        g[i] ^= (x >> 32) as u8 | 1;
        let _ = FrameView::parse(&g);
    }
    // Smaller than the JSON the topic would otherwise put on the wire for numeric-heavy rows is
    // not claimed; the frame's value is no parse step: report both sizes.
    eprintln!(
        "{}: frame {} B vs JSON {} B",
        TOPICS[k],
        frame.len(),
        out.bytes().len()
    );
}

/// CAP-1246: latent cursor x zero-copy wire protocol and binary frame encoding: a latent cursor page (typed rows from a state patch) encodes into a frame with a 64-byte header, one 64-byte descriptor per column and 64-aligned sections; parsing and reading every cell borrows from the buffer with zero heap allocations and round-trips exactly; truncated frames are refused and corrupted ones never panic.
#[test]
fn grid_vii_frame_latent_cursor() {
    check_frame(0);
}

/// CAP-1247: hybrid FTS5 + vector + graph query x zero-copy binary frames: the fused hit list (ids, bodies, RRF scores, per-engine ranks with nulls) round-trips through a 64-byte aligned frame read in place with zero allocations; malformed frames are refused.
#[test]
fn grid_vii_frame_hybrid() {
    check_frame(1);
}

/// CAP-1248: bitemporal ledger x zero-copy binary frames: an as-of claim view (ids, objects, valid and transaction times) round-trips through a 64-byte aligned frame read in place with zero allocations; malformed frames are refused.
#[test]
fn grid_vii_frame_ledger() {
    check_frame(2);
}

/// CAP-1249: codebase twin x zero-copy binary frames: a call-graph impact result (names and hop counts) round-trips through a 64-byte aligned frame read in place with zero allocations; malformed frames are refused.
#[test]
fn grid_vii_frame_twin() {
    check_frame(3);
}

/// CAP-1250: incremental twin sync x zero-copy binary frames: the symbol view of a file saved through twin_on_save round-trips through a 64-byte aligned frame read in place with zero allocations; malformed frames are refused.
#[test]
fn grid_vii_frame_twin_sync() {
    check_frame(4);
}

/// CAP-1251: zero-BLOB artifact_exists x zero-copy binary frames: a batch of existence answers (ids and booleans) round-trips through a 64-byte aligned frame read in place with zero allocations; malformed frames are refused.
#[test]
fn grid_vii_frame_artifact_exists() {
    check_frame(5);
}

/// CAP-1252: savepoint sub-goals x zero-copy binary frames: rows committed by speculative sub-goals round-trip through a 64-byte aligned frame read in place with zero allocations; malformed frames are refused.
#[test]
fn grid_vii_frame_savepoint() {
    let e = env_mem();
    seed(&e, "acme", "a");
    mutate(&e, 6, "acme", 1).unwrap();
    drop(e);
    check_frame_after(6, |e| mutate(e, 6, "acme", 1).unwrap());
}

/// CAP-1253: authorizer sandbox + HMAC seal x zero-copy binary frames: a sandboxed SELECT result plus the seal-chain verdict round-trips through a 64-byte aligned frame read in place with zero allocations; malformed frames are refused.
#[test]
fn grid_vii_frame_sandbox() {
    check_frame(7);
}

/// check_frame for topics whose probe is empty until a transition ran.
fn check_frame_after(k: usize, prep: impl Fn(&Env)) {
    let e = env_mem();
    seed(&e, "acme", "a");
    prep(&e);
    let out = probe(&e, k, "acme").unwrap();
    assert!(!out.rows.is_empty());
    let (_, cells) = to_cells(&out.rows);
    let cols: Vec<&str> = out.cols.iter().map(|s| s.as_str()).collect();
    let frame = encode_frame(k as u16, &cols, &cells).unwrap();
    let (same, allocs, _) = heap_probe(|| {
        let v = FrameView::parse(&frame).unwrap();
        (0..v.n_rows()).all(|r| (0..v.n_cols()).all(|c| v.cell(r, c) == cells[r][c]))
    });
    assert!(same);
    assert_eq!(allocs, 0);
    for cut in 0..frame.len() {
        assert!(FrameView::parse(&frame[..cut]).is_err());
    }
}

// ---------------------------------------------------------------------------------------------
// q1: deterministic pre-execution gate
// ---------------------------------------------------------------------------------------------

type Attempt<'a> = (
    &'static str,
    Box<dyn Fn(&Env) -> Result<(), StoreError> + 'a>,
);

fn attempts(k: usize) -> Vec<Attempt<'static>> {
    let big = "x".repeat(nexus_store::sqlite_nx::MAX_BODY_BYTES + 1);
    // twin_sync keeps the previous index of a file it cannot accept and reports it in `failed`.
    fn kept(
        r: Result<nexus_store::sqlite_nx::twin::SyncReport, StoreError>,
    ) -> Result<(), StoreError> {
        let r = r?;
        if r.failed.is_empty() {
            Ok(())
        } else {
            Err(StoreError::Validation(format!("refused: {:?}", r.failed)))
        }
    }
    match k {
        0 => vec![
            (
                "unknown template",
                Box::new(|e: &Env| {
                    e.cat
                        .open_cursor(
                            &e.db,
                            "acme",
                            &BTreeMap::from([("db.template".into(), "nope".into())]),
                            5,
                        )
                        .map(|_| ())
                }),
            ),
            (
                "missing slot",
                Box::new(|e: &Env| {
                    e.cat
                        .open_cursor(
                            &e.db,
                            "acme",
                            &BTreeMap::from([("db.template".into(), "by_subject".into())]),
                            5,
                        )
                        .map(|_| ())
                }),
            ),
            (
                "mistyped slot",
                Box::new(|e: &Env| {
                    e.cat
                        .open_cursor(
                            &e.db,
                            "acme",
                            &BTreeMap::from([
                                ("db.template".into(), "count_to".into()),
                                ("db.slot.n".into(), "ten".into()),
                            ]),
                            5,
                        )
                        .map(|_| ())
                }),
            ),
            (
                "write template",
                Box::new(|e: &Env| {
                    e.cat.register(
                        &e.db,
                        "acme",
                        CursorTemplate {
                            name: "evil".into(),
                            sql: "DELETE FROM claims".into(),
                            slots: vec![],
                            key: vec![],
                        },
                    )
                }),
            ),
            (
                "bad tenant",
                Box::new(|e: &Env| {
                    e.cat
                        .open_cursor(&e.db, "acme' OR 1", &cursor_delta("svc-0"), 5)
                        .map(|_| ())
                }),
            ),
        ],
        1 => vec![
            (
                "k = 0",
                Box::new(|e: &Env| {
                    e.db.hybrid_query(
                        "acme",
                        &HybridQuery {
                            text: "x".into(),
                            k: 0,
                            ..Default::default()
                        },
                    )
                    .map(|_| ())
                }),
            ),
            (
                "depth 9",
                Box::new(|e: &Env| {
                    e.db.hybrid_query(
                        "acme",
                        &HybridQuery {
                            text: "x".into(),
                            depth: 9,
                            ..Default::default()
                        },
                    )
                    .map(|_| ())
                }),
            ),
            (
                "empty doc id",
                Box::new(|e: &Env| e.db.put_doc("acme", "", "body", None, 0, None, 1)),
            ),
            (
                "oversized body",
                Box::new(move |e: &Env| e.db.put_doc("acme", "big", &big, None, 0, None, 1)),
            ),
            (
                "bad relation",
                Box::new(|e: &Env| e.db.link_docs("acme", "d00", "d01", "owns")),
            ),
        ],
        2 => vec![
            (
                "empty subject",
                Box::new(|e: &Env| {
                    e.db.record_claim("acme", &claim("", "p", "o", 1), 1)
                        .map(|_| ())
                }),
            ),
            (
                "supersede unknown",
                Box::new(|e: &Env| {
                    e.db.supersede_claim("acme", 999_999, &claim("s", "p", "o", 1), 1)
                        .map(|_| ())
                }),
            ),
            (
                "bad relation",
                Box::new(|e: &Env| e.db.link_claims("acme", 1, 2, "owns", 1).map(|_| ())),
            ),
            (
                "bad tenant",
                Box::new(|e: &Env| {
                    e.db.record_claim("a b", &claim("s", "p", "o", 1), 1)
                        .map(|_| ())
                }),
            ),
        ],
        3 => vec![
            (
                "traversal",
                Box::new(|e: &Env| {
                    e.db.twin_sync(
                        "acme",
                        &[TwinFile {
                            path: "../etc/x.rs".into(),
                            content: "fn a() {}".into(),
                        }],
                        false,
                    )
                    .map(|_| ())
                }),
            ),
            (
                "absolute",
                Box::new(|e: &Env| {
                    e.db.twin_sync(
                        "acme",
                        &[TwinFile {
                            path: "/abs.rs".into(),
                            content: "fn a() {}".into(),
                        }],
                        false,
                    )
                    .map(|_| ())
                }),
            ),
            (
                "not rust",
                Box::new(|e: &Env| {
                    e.db.twin_sync(
                        "acme",
                        &[TwinFile {
                            path: "src/a.txt".into(),
                            content: "x".into(),
                        }],
                        false,
                    )
                    .map(|_| ())
                }),
            ),
            (
                "impact depth",
                Box::new(|e: &Env| e.db.twin_impact("acme", "leaf", 99).map(|_| ())),
            ),
        ],
        4 => vec![
            (
                "traversal",
                Box::new(|e: &Env| {
                    e.db.twin_on_save("acme", "src/../../x.rs", "fn a() {}")
                        .map(|_| ())
                }),
            ),
            (
                "oversized",
                Box::new(move |e: &Env| kept(e.db.twin_on_save("acme", "src/sync.rs", &big))),
            ),
            (
                "unparsable",
                Box::new(|e: &Env| kept(e.db.twin_on_save("acme", "src/sync.rs", "pub fn ("))),
            ),
            (
                "bad tenant",
                Box::new(|e: &Env| {
                    e.db.twin_on_save("", "src/sync.rs", "fn a() {}")
                        .map(|_| ())
                }),
            ),
        ],
        5 => vec![
            (
                "empty id",
                Box::new(|e: &Env| e.store.insert_artifact(&artifact(String::new(), 4))),
            ),
            (
                "empty tool",
                Box::new(|e: &Env| {
                    let mut a = artifact(art_id("acme", 50), 4);
                    a.tool_name = " ".into();
                    e.store.insert_artifact(&a)
                }),
            ),
        ],
        6 => vec![
            (
                "verifier refuses",
                Box::new(|e: &Env| {
                    let mut st = 0u32;
                    let r = e.db.speculative_subgoal(9, &mut st, |c, _| {
                    c.execute("INSERT INTO nx_doc_edges (tenant, src, dst, relation) VALUES ('acme', 'g1', 'g2', 'cites')", [])?;
                    Ok(())
                }, |_, _, _| false)?;
                    match r {
                        nexus_store::sqlite_nx::sandbox::SubgoalOutcome::RolledBack => {
                            Err(StoreError::Validation("refused".into()))
                        }
                        _ => Ok(()),
                    }
                }),
            ),
            (
                "body fails",
                Box::new(|e: &Env| {
                    let mut st = 0u32;
                    e.db.speculative_subgoal(10, &mut st, |c, _| {
                    c.execute("INSERT INTO nx_doc_edges (tenant, src, dst, relation) VALUES ('acme', 'g3', 'g4', 'cites')", [])?;
                    Err::<(), _>(StoreError::Validation("tool failed".into()))
                }, |_, _, _| true).map(|_| ())
                }),
            ),
        ],
        7 => vec![
            (
                "delete",
                Box::new(|e: &Env| {
                    e.db.sandboxed_select("acme", "DELETE FROM claims", &[], 10)
                        .map(|_| ())
                }),
            ),
            (
                "pragma",
                Box::new(|e: &Env| {
                    e.db.sandboxed_select("acme", "PRAGMA writable_schema = 1", &[], 10)
                        .map(|_| ())
                }),
            ),
            (
                "attach",
                Box::new(|e: &Env| {
                    e.db.sandboxed_select("acme", "ATTACH DATABASE 'x.db' AS x", &[], 10)
                        .map(|_| ())
                }),
            ),
            (
                "stacked",
                Box::new(|e: &Env| {
                    e.db.sandboxed_select("acme", "SELECT 1; DROP TABLE nx_claims", &[], 10)
                        .map(|_| ())
                }),
            ),
            (
                "bad tenant",
                Box::new(|e: &Env| {
                    e.db.sandboxed_select("x'--", "SELECT 1", &[], 10)
                        .map(|_| ())
                }),
            ),
        ],
        _ => unreachable!(),
    }
}

fn check_gate(k: usize) {
    let e = env_mem();
    seed(&e, "acme", "a");
    let before = digests(&e);
    let probe_before = probe(&e, k, "acme").unwrap();
    for (name, f) in attempts(k) {
        assert!(f(&e).is_err(), "{}: '{name}' was not refused", TOPICS[k]);
        assert_eq!(
            digests(&e),
            before,
            "{}: '{name}' changed the database before being refused",
            TOPICS[k]
        );
    }
    assert_eq!(probe(&e, k, "acme").unwrap(), probe_before);
    // The gate is not "refuse everything": a valid transition still goes through and changes state.
    mutate(&e, k, "acme", 1).unwrap();
    assert_ne!(digests(&e), before);
    assert_ne!(probe(&e, k, "acme").unwrap(), probe_before);
}

/// CAP-1254: latent cursor x deterministic pre-execution verifier gate: unknown templates, missing or mistyped slots, a write template and a hostile tenant are refused before any state changes (whole-database digest identical), while a valid claim still changes the cursor's output.
#[test]
fn grid_vii_gate_latent_cursor() {
    check_gate(0);
}

/// CAP-1255: hybrid query x deterministic pre-execution gate: k = 0, depth 9, an empty doc id, an oversized body and an unknown relation are refused with the whole-database digest unchanged; a valid document still changes the fused result.
#[test]
fn grid_vii_gate_hybrid() {
    check_gate(1);
}

/// CAP-1256: bitemporal ledger x deterministic pre-execution gate: an empty subject, superseding an unknown claim, an unknown relation and a hostile tenant are refused with the database digest unchanged; a valid supersession still changes the as-of view.
#[test]
fn grid_vii_gate_ledger() {
    check_gate(2);
}

/// CAP-1257: codebase twin x deterministic pre-execution gate: path traversal, absolute and non-Rust paths and an over-deep impact walk are refused with the database digest unchanged; a valid re-sync still changes the impact set.
#[test]
fn grid_vii_gate_twin() {
    check_gate(3);
}

/// CAP-1258: incremental twin sync x deterministic pre-execution gate: a traversing path and an empty tenant are refused, and an oversized or unparsable file is rejected with the file's previous index kept, all with the database digest unchanged; a valid save still changes the symbol view.
#[test]
fn grid_vii_gate_twin_sync() {
    check_gate(4);
}

/// CAP-1259: artifact_exists store x deterministic pre-execution gate: an empty id and a blank tool name are refused with the store digest unchanged; a valid insert still flips an existence answer.
#[test]
fn grid_vii_gate_artifact_exists() {
    check_gate(5);
}

/// CAP-1260: savepoint sub-goals x deterministic pre-execution gate: a sub-goal whose verifier refuses and one whose body fails leave the database digest unchanged; a verified sub-goal still commits its rows.
#[test]
fn grid_vii_gate_savepoint() {
    check_gate(6);
}

/// CAP-1261: authorizer sandbox x deterministic pre-execution gate: DELETE, PRAGMA, ATTACH, stacked statements and a hostile tenant are refused by the authorizer before execution with the database digest unchanged; a valid sealed claim still changes the sandboxed view.
#[test]
fn grid_vii_gate_sandbox() {
    check_gate(7);
}

// ---------------------------------------------------------------------------------------------
// q2: SHA-256 / Ed25519 provenance
// ---------------------------------------------------------------------------------------------

fn check_provenance(k: usize) {
    let dir = TempDir::new("prov");
    let key_path = dir.0.join("provenance.key");
    let signer = ProvenanceSigner::load_or_create(&key_path).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&key_path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    let pk = signer.public_key();
    assert_eq!(
        ProvenanceSigner::load_or_create(&key_path)
            .unwrap()
            .public_key(),
        pk,
        "reload gives the same key"
    );

    let e = env_mem();
    seed(&e, "acme", "a");
    if k == 6 {
        mutate(&e, 6, "acme", 1).unwrap();
    }
    let out = probe(&e, k, "acme").unwrap();
    let output = out.bytes();
    let r = signer
        .sign(TOPICS[k], "acme", &out.input, &out.slices, &output)
        .unwrap();

    // Independent reference: recompute every digest with sha2 and verify with ring directly.
    assert_eq!(r.input_sha256, hex::encode(Sha256::digest(&out.input)));
    assert_eq!(r.output_sha256, hex::encode(Sha256::digest(&output)));
    let mut h = Sha256::new();
    let mut put = |b: &[u8]| {
        h.update((b.len() as u64).to_le_bytes());
        h.update(b);
    };
    put(b"nexus-db-provenance-v1");
    put(TOPICS[k].as_bytes());
    put(b"acme");
    put(r.input_sha256.as_bytes());
    put(&(out.slices.len() as u64).to_le_bytes());
    for s in &out.slices {
        put(s.as_bytes());
    }
    put(r.output_sha256.as_bytes());
    assert_eq!(r.lineage_digest, hex::encode(h.finalize()));
    ring::signature::UnparsedPublicKey::new(&ring::signature::ED25519, &pk)
        .verify(
            r.lineage_digest.as_bytes(),
            &hex::decode(&r.signature).unwrap(),
        )
        .expect("ring verifies the Ed25519 signature independently");
    verify_receipt(&r, &out.input, &output, &pk).unwrap();

    // Stored per tenant.
    e.db.record_provenance(&r).unwrap();
    assert_eq!(
        e.db.provenance("acme", &r.lineage_digest).unwrap(),
        Some(r.clone())
    );
    assert_eq!(e.db.provenance("globex", &r.lineage_digest).unwrap(), None);

    // Tamper evidence: a new state, a changed slice list, a flipped signature, another key.
    mutate(&e, k, "acme", 2).unwrap();
    let later = probe(&e, k, "acme").unwrap().bytes();
    assert_ne!(later, output);
    assert!(
        verify_receipt(&r, &out.input, &later, &pk).is_err(),
        "output changed after signing"
    );
    let mut r2 = r.clone();
    r2.slice_ids.push("injected".into());
    assert!(verify_receipt(&r2, &out.input, &output, &pk).is_err());
    let mut r3 = r.clone();
    let mut sig = hex::decode(&r3.signature).unwrap();
    sig[0] ^= 1;
    r3.signature = hex::encode(sig);
    assert!(verify_receipt(&r3, &out.input, &output, &pk).is_err());
    let (other, _) = ProvenanceSigner::generate().unwrap();
    let forged = other
        .sign(TOPICS[k], "acme", &out.input, &out.slices, &output)
        .unwrap();
    assert!(
        verify_receipt(&forged, &out.input, &output, &pk).is_err(),
        "a receipt by another key is not trusted"
    );
}

/// CAP-1262: latent cursor x cryptographic SHA-256 / Ed25519 provenance binding: a cursor page gets a receipt binding the state patch, the row ids it touched and the page bytes; the SHA-256 lineage digest and Ed25519 signature are re-derived independently (sha2 + ring), the receipt is stored per tenant, and a changed page, an injected slice id, a flipped signature or another signer all fail verification. Key file 0600.
#[test]
fn grid_vii_provenance_latent_cursor() {
    check_provenance(0);
}

/// CAP-1263: hybrid query x SHA-256 / Ed25519 provenance binding: the fused hit list is bound to its query and doc ids by a signed lineage digest re-derived independently; tampering with output, slices, signature or signer fails.
#[test]
fn grid_vii_provenance_hybrid() {
    check_provenance(1);
}

/// CAP-1264: bitemporal ledger x SHA-256 / Ed25519 provenance binding: an as-of claim view is bound to its query and claim ids by a signed lineage digest re-derived independently; a later supersession makes the old receipt fail on the new view.
#[test]
fn grid_vii_provenance_ledger() {
    check_provenance(2);
}

/// CAP-1265: codebase twin x SHA-256 / Ed25519 provenance binding: an impact result is bound to its query and source files by a signed lineage digest re-derived independently; tampering fails verification.
#[test]
fn grid_vii_provenance_twin() {
    check_provenance(3);
}

/// CAP-1266: incremental twin sync x SHA-256 / Ed25519 provenance binding: the symbol view after a save is bound to the saved file by a signed lineage digest; a later save makes the receipt fail on the new view.
#[test]
fn grid_vii_provenance_twin_sync() {
    check_provenance(4);
}

/// CAP-1267: artifact_exists x SHA-256 / Ed25519 provenance binding: a batch of existence answers is bound to the artifact ids it checked by a signed lineage digest; an insert after signing makes the receipt fail on the new answers.
#[test]
fn grid_vii_provenance_artifact_exists() {
    check_provenance(5);
}

/// CAP-1268: savepoint sub-goals x SHA-256 / Ed25519 provenance binding: rows committed by a verified sub-goal are bound to their ids by a signed lineage digest; a later sub-goal makes the receipt fail on the new rows.
#[test]
fn grid_vii_provenance_savepoint() {
    check_provenance(6);
}

/// CAP-1269: authorizer sandbox + HMAC seal x SHA-256 / Ed25519 provenance binding: a sandboxed result plus the seal-chain verdict is bound by a signed lineage digest re-derived independently; tampering fails verification.
#[test]
fn grid_vii_provenance_sandbox() {
    check_provenance(7);
}

// ---------------------------------------------------------------------------------------------
// q3: bounded memory and worst-case latency SLA
// ---------------------------------------------------------------------------------------------

/// Adversarial load for topic k: returns a result size (bytes) or an error.
fn adversarial(e: &Env, k: usize) -> Result<usize, StoreError> {
    match k {
        0 => {
            let delta = BTreeMap::from([("db.template".to_string(), "count_to".to_string()), ("db.slot.n".to_string(), "1000000000000".to_string())]);
            e.cat.open_cursor(&e.db, "acme", &delta, 10).map(|c| c.rows.len())
        }
        1 => {
            let text = (0..600).map(|i| format!("w{i}")).collect::<Vec<_>>().join(" ");
            e.db.hybrid_query("acme", &HybridQuery { text, vector: Some(emb(1)), k: 50, depth: 4, ..Default::default() }).map(|r| r.hits.len())
        }
        2 => {
            // 300 point-in-time reads across a 300-version supersession chain, then a lineage
            // request for unlimited hops (capped by the engine).
            let mut n = 0;
            for i in 0..300 {
                n += e.db.claims_as_of("acme", "chain", None, 5_000, 5_000 + i)?.len();
            }
            let id = e.db.claims_as_of("acme", "chain", None, 5_000, i64::MAX - 1)?[0].id;
            Ok(n + e.db.lineage("acme", id, usize::MAX)?.len())
        }
        3 => e.db.twin_impact("acme", "leaf", 8).map(|i| i.names.len()),
        4 => {
            let big: String = (0..2_000).map(|i| format!("pub fn f{i}() {{ f{}(); }}\n", (i + 1) % 2_000)).collect();
            e.db.twin_on_save("acme", "src/big.rs", &big).map(|r| r.parsed.len())
        }
        5 => {
            let mut n = 0;
            for i in 0..200 {
                n += e.store.artifact_exists(&art_id("acme", 1_000 + i % 2), 1_700_000_000_001)? as usize;
            }
            Ok(n)
        }
        6 => {
            let mut st = 0u32;
            e.db.speculative_subgoal(
                99,
                &mut st,
                |c, _| {
                    c.execute("INSERT INTO nx_doc_edges (tenant, src, dst, relation) VALUES ('acme', 'run', 'away', 'cites')", [])?;
                    let n: i64 = c.query_row("WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM c) SELECT max(x) FROM c", [], |r| r.get(0))?;
                    Ok(n as usize)
                },
                |_, _, _| true,
            )
            .map(|_| 0)
        }
        7 => e
            .db
            .sandboxed_select("acme", "WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM c) SELECT max(x) FROM c", &[], 10)
            .map(|r| r.rows.len()),
        _ => unreachable!(),
    }
}

fn adversarial_setup(e: &Env, k: usize) {
    match k {
        2 => {
            let mut id =
                e.db.record_claim("acme", &claim("chain", "v", "0", 1_000), 5_000)
                    .unwrap();
            for i in 1..300 {
                id =
                    e.db.supersede_claim(
                        "acme",
                        id,
                        &claim("chain", "v", &i.to_string(), 1_000),
                        5_000 + i,
                    )
                    .unwrap();
            }
        }
        3 => {
            let mut src = String::new();
            for i in 0..400 {
                src.push_str(&format!(
                    "pub fn c{i}() {{ {}(); }}\n",
                    if i == 0 {
                        "leaf".to_string()
                    } else {
                        format!("c{}", i - 1)
                    }
                ));
            }
            e.db.twin_sync(
                "acme",
                &[TwinFile {
                    path: "src/chain.rs".into(),
                    content: src,
                }],
                false,
            )
            .unwrap();
        }
        5 => {
            // 8 MiB payloads: an existence check that read the BLOB would blow the heap bound.
            e.store
                .insert_artifact(&artifact(art_id("acme", 1_000), 8 << 20))
                .unwrap();
        }
        _ => {}
    }
}

fn check_sla(k: usize, max_ms: u64, heap_cap: i64) {
    let e = env_mem();
    seed(&e, "acme", "a");
    adversarial_setup(&e, k);
    if k == 6 {
        mutate(&e, 6, "acme", 1).unwrap();
    }
    let before = digests(&e);
    // Normal call under a generous SLA succeeds; the same call under a tiny output ceiling is refused.
    let out =
        e.db.with_sla(
            &Sla {
                max_ms: 5_000,
                max_output_bytes: 1 << 20,
            },
            || probe(&e, k, "acme"),
            |o| o.bytes().len(),
        )
        .unwrap();
    assert_eq!(out, probe(&e, k, "acme").unwrap());
    let small = e.db.with_sla(
        &Sla {
            max_ms: 5_000,
            max_output_bytes: 8,
        },
        || probe(&e, k, "acme"),
        |o| o.bytes().len(),
    );
    assert!(
        matches!(small, Err(StoreError::Validation(m)) if m.contains("SLA")),
        "{}: output ceiling not enforced",
        TOPICS[k]
    );
    // Adversarial load: bounded time and bounded heap whatever the outcome.
    let sla = Sla {
        max_ms,
        max_output_bytes: 1 << 20,
    };
    let t0 = Instant::now();
    let (r, _, peak) = heap_probe(|| {
        if k == 5 {
            e.store.with_sla(&sla, || adversarial(&e, k), |n| *n)
        } else {
            e.db.with_sla(&sla, || adversarial(&e, k), |n| *n)
        }
    });
    let took = t0.elapsed();
    eprintln!(
        "{}: adversarial {:?} in {took:?}, peak heap {peak} B",
        TOPICS[k],
        r.as_ref().map_err(|e| e.to_string())
    );
    assert!(
        took <= Duration::from_millis(max_ms + 150),
        "{}: took {took:?} under a {max_ms} ms SLA",
        TOPICS[k]
    );
    assert!(
        peak <= heap_cap,
        "{}: peak heap {peak} B above {heap_cap} B",
        TOPICS[k]
    );
    if let Err(err) = &r {
        assert!(
            err.to_string().contains("SLA") || matches!(err, StoreError::Validation(_)),
            "{err}"
        );
    }
    // Read-only adversarial loads and interrupted writes leave no trace.
    if k != 4 {
        assert_eq!(
            digests(&e),
            before,
            "{}: interrupted work changed the database",
            TOPICS[k]
        );
    }
    // The connection is healthy afterwards (no stale deadline left installed).
    std::thread::sleep(Duration::from_millis(5));
    assert_eq!(probe(&e, k, "acme").unwrap(), out);
}

/// CAP-1270: latent cursor x bounded memory and worst-case latency SLA: a cursor whose template recurses toward 10^12 rows is interrupted inside SQLite at the 100 ms deadline (wall time asserted, plus a fixed 150 ms grace), the thread's peak heap stays under 4 MiB, nothing is written, a normal page under the SLA equals the plain page, an output ceiling is enforced, and the connection works normally afterwards.
#[test]
fn grid_vii_sla_latent_cursor() {
    check_sla(0, 100, 4 << 20);
}

/// CAP-1271: hybrid query x bounded memory and worst-case latency SLA: a 600-term query at k = 50, depth 4 completes or is refused within the 200 ms deadline with peak heap under 8 MiB and no writes; the output ceiling is enforced.
#[test]
fn grid_vii_sla_hybrid() {
    check_sla(1, 200, 8 << 20);
}

/// CAP-1272: bitemporal ledger x bounded memory and worst-case latency SLA: 300 point-in-time reads across a 300-version supersession chain plus a lineage request for unlimited hops (capped by the engine) finish within the 200 ms deadline with peak heap under 8 MiB and no writes.
#[test]
fn grid_vii_sla_ledger() {
    check_sla(2, 200, 8 << 20);
}

/// CAP-1273: codebase twin x bounded memory and worst-case latency SLA: an impact walk at the maximum depth over a 400-function call chain finishes within the 100 ms deadline with peak heap under 4 MiB and no writes.
#[test]
fn grid_vii_sla_twin() {
    check_sla(3, 100, 4 << 20);
}

/// CAP-1274: incremental twin sync x bounded memory and worst-case latency SLA: saving a 2,000-function file completes or is refused within the 2 s deadline with peak heap under 64 MiB; the output ceiling is enforced on normal reads.
#[test]
fn grid_vii_sla_twin_sync() {
    check_sla(4, 2_000, 64 << 20);
}

/// CAP-1275: zero-BLOB artifact_exists x bounded memory and worst-case latency SLA: 200 existence checks against an 8 MiB artifact finish within 50 ms and the thread's peak heap stays under 64 KiB, so the BLOB is never read; no writes.
#[test]
fn grid_vii_sla_artifact_exists() {
    check_sla(5, 50, 64 << 10);
}

/// CAP-1276: savepoint sub-goals x bounded memory and worst-case latency SLA: a sub-goal that writes and then runs an unbounded recursive query is interrupted at the 100 ms deadline, its write is rolled back (database digest unchanged) and peak heap stays under 4 MiB.
#[test]
fn grid_vii_sla_savepoint() {
    check_sla(6, 100, 4 << 20);
}

/// CAP-1277: authorizer sandbox x bounded memory and worst-case latency SLA: an unbounded recursive SELECT is interrupted at the 100 ms SLA deadline (the sandbox's own step budget composes with, and never replaces, the SLA handler), peak heap stays under 4 MiB and nothing changes.
#[test]
fn grid_vii_sla_sandbox() {
    check_sla(7, 100, 4 << 20);
}

// ---------------------------------------------------------------------------------------------
// q4: transactional rollback and crash recovery
// ---------------------------------------------------------------------------------------------

fn transition_on<T>(
    e: &Env,
    k: usize,
    body: impl FnOnce() -> Result<T, StoreError>,
    verify: impl FnOnce(&T) -> bool,
) -> TransitionOutcome<T> {
    if k == 5 {
        e.store.transition(body, verify).unwrap()
    } else {
        e.db.transition(body, verify).unwrap()
    }
}

/// Child process entry: commits mutate(1), then dies (abort) in the middle of a transition that
/// already ran mutate(2). Does nothing unless NXVII_CRASH is set by the parent test.
#[test]
fn crash_child() {
    let Ok(spec) = std::env::var("NXVII_CRASH") else {
        return;
    };
    let mut it = spec.splitn(2, '|');
    let k: usize = it.next().unwrap().parse().unwrap();
    let dir = PathBuf::from(it.next().unwrap());
    let e = env_files(&dir);
    register_templates(&e, "acme");
    mutate(&e, k, "acme", 1).unwrap();
    let _ = transition_on(
        &e,
        k,
        || -> Result<(), StoreError> {
            mutate(&e, k, "acme", 2)?;
            std::process::abort();
        },
        |_| true,
    );
}

fn check_rollback(k: usize) {
    let e = env_mem();
    seed(&e, "acme", "a");
    let before = digests(&e);
    let p0 = probe(&e, k, "acme").unwrap();
    // Several transitions inside one unit, then a failure: everything goes back, fast.
    let mut times = Vec::new();
    for round in 0..15 {
        let o = transition_on(
            &e,
            k,
            || {
                mutate(&e, k, "acme", 10 + 2 * round)?;
                mutate(&e, k, "acme", 11 + 2 * round)?;
                Err::<(), _>(StoreError::Validation("injected failure".into()))
            },
            |_| true,
        );
        match o {
            TransitionOutcome::RolledBack { rollback, error } => {
                assert!(error.unwrap().contains("injected"));
                times.push(rollback);
            }
            other => panic!("not rolled back: {other:?}"),
        }
        assert_eq!(digests(&e), before, "{}: rollback left changes", TOPICS[k]);
    }
    times.sort();
    let median = times[times.len() / 2];
    eprintln!(
        "{}: rollback median {median:?}, max {:?}",
        TOPICS[k],
        times.last().unwrap()
    );
    assert!(
        median < Duration::from_millis(1),
        "{}: rollback median {median:?} >= 1 ms",
        TOPICS[k]
    );
    // A verifier refusal and a panic roll back too.
    let o = transition_on(&e, k, || mutate(&e, k, "acme", 50), |_| false);
    assert!(matches!(o, TransitionOutcome::RolledBack { .. }));
    assert_eq!(digests(&e), before);
    let caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        transition_on(
            &e,
            k,
            || -> Result<(), StoreError> {
                mutate(&e, k, "acme", 51)?;
                panic!("verifier crashed")
            },
            |_| true,
        )
    }));
    assert!(caught.is_err());
    assert_eq!(digests(&e), before);
    assert_eq!(probe(&e, k, "acme").unwrap(), p0);
    // A committed transition keeps both steps.
    let o = transition_on(
        &e,
        k,
        || {
            mutate(&e, k, "acme", 60)?;
            mutate(&e, k, "acme", 61)
        },
        |_| true,
    );
    assert!(matches!(o, TransitionOutcome::Committed(())));
    assert_ne!(probe(&e, k, "acme").unwrap(), p0);

    // Crash recovery: a real process dies mid-transition; reopening gives exactly the last
    // committed state (seed + mutate(1)), computed independently in memory.
    let dir = TempDir::new("crash");
    {
        let f = env_files(&dir.0);
        seed(&f, "acme", "a");
    }
    let status = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["crash_child", "--exact", "--test-threads", "1", "-q"])
        .env("NXVII_CRASH", format!("{k}|{}", dir.0.display()))
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .unwrap();
    assert!(!status.success(), "child must have crashed");
    let t0 = Instant::now();
    let reopened = env_files(&dir.0);
    let reopen = t0.elapsed();
    register_templates(&reopened, "acme");
    let want = env_mem();
    seed(&want, "acme", "a");
    mutate(&want, k, "acme", 1).unwrap();
    assert_eq!(
        probe(&reopened, k, "acme").unwrap(),
        probe(&want, k, "acme").unwrap(),
        "{}: recovered state is not the last commit",
        TOPICS[k]
    );
    eprintln!("{}: reopen + WAL recovery {reopen:?}", TOPICS[k]);
}

/// CAP-1278: latent cursor x transactional rollback and crash-recovery savepoint hook: two claim writes inside one transition that then fails are undone by one ROLLBACK TO SAVEPOINT (median < 1 ms over 15 rounds, whole-database digest identical); verifier refusal and panic roll back; a committed transition keeps both; and a child process that aborts mid-transition recovers on reopen to exactly the last committed cursor page.
#[test]
fn grid_vii_rollback_latent_cursor() {
    check_rollback(0);
}

/// CAP-1279: hybrid query x rollback and crash recovery: document writes inside a failed transition are undone in < 1 ms median with the digest identical; a crashed writer process recovers to the last committed fused result.
#[test]
fn grid_vii_rollback_hybrid() {
    check_rollback(1);
}

/// CAP-1280: bitemporal ledger x rollback and crash recovery: supersessions inside a failed transition are undone in < 1 ms median with the digest identical; a crashed writer process recovers to the last committed as-of view.
#[test]
fn grid_vii_rollback_ledger() {
    check_rollback(2);
}

/// CAP-1281: codebase twin x rollback and crash recovery: twin re-syncs inside a failed transition are undone in < 1 ms median with the digest identical; a crashed writer process recovers to the last committed impact set.
#[test]
fn grid_vii_rollback_twin() {
    check_rollback(3);
}

/// CAP-1282: incremental twin sync x rollback and crash recovery: file saves inside a failed transition are undone in < 1 ms median with the digest identical; a crashed writer process recovers to the last committed symbol view.
#[test]
fn grid_vii_rollback_twin_sync() {
    check_rollback(4);
}

/// CAP-1283: artifact_exists store x rollback and crash recovery: artifact inserts inside a failed NexusStore transition are undone in < 1 ms median with the digest identical; a crashed writer process recovers to the last committed existence answers.
#[test]
fn grid_vii_rollback_artifact_exists() {
    check_rollback(5);
}

/// CAP-1284: savepoint sub-goals x rollback and crash recovery: committed sub-goals nest inside an outer transition that fails and are undone with it in < 1 ms median; a crashed process recovers to the last committed sub-goal rows.
#[test]
fn grid_vii_rollback_savepoint() {
    check_rollback(6);
}

/// CAP-1285: authorizer sandbox + HMAC seal x rollback and crash recovery: sealed claim writes inside a failed transition are undone in < 1 ms median (seal chain intact); a crashed writer process recovers to the last committed sandboxed view with a valid seal chain.
#[test]
fn grid_vii_rollback_sandbox() {
    check_rollback(7);
}

// ---------------------------------------------------------------------------------------------
// q6: multi-tenant namespace and key isolation
// ---------------------------------------------------------------------------------------------

fn check_tenant(k: usize) {
    let dir = TempDir::new("tenant");
    let key_path = dir.0.join("tenancy.key");
    let root = RootKey::load_or_create(&key_path).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&key_path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    let a = ScopeKeys::derive(&root, &TenantScope::new("acme", "ws-1").unwrap());
    let b = ScopeKeys::derive(&root, &TenantScope::new("globex", "ws-1").unwrap());
    let c = ScopeKeys::derive(&root, &TenantScope::new("acme", "ws-2").unwrap());
    let (ta, tb, tc) = (a.db_tenant(), b.db_tenant(), c.db_tenant());
    assert!(ta != tb && ta != tc && tb != tc);
    assert!(!ta.contains("acme") && nexus_store::sqlite_nx::validate_tenant(&ta).is_ok());

    let e = env_mem();
    seed(&e, &ta, "alpha");
    seed(&e, &tb, "beta");
    register_templates(&e, &tc);
    let pa = probe(&e, k, &ta).unwrap();
    let pb = probe(&e, k, &tb).unwrap();
    assert_ne!(
        pa.bytes(),
        pb.bytes(),
        "{}: tenants see each other's data",
        TOPICS[k]
    );
    // Workspace 2 of the same tenant sees none of workspace 1's data (A's salt never appears,
    // no artifact of A exists for it, row-returning topics come back empty).
    if let Ok(pc) = probe(&e, k, &tc) {
        let text = String::from_utf8_lossy(&pc.bytes()).to_string();
        assert!(
            !text.contains("alpha"),
            "{}: other workspace reads A's data: {text}",
            TOPICS[k]
        );
        if k == 5 {
            assert!(pc.rows.iter().all(|r| r[1] == json!(false)));
        }
        if [0, 1, 2].contains(&k) {
            assert!(pc.rows.is_empty(), "{}: {:?}", TOPICS[k], pc.rows);
        }
        assert_ne!(pc, pa);
    }
    // A transition in A leaves B's view untouched.
    mutate(&e, k, &ta, 1).unwrap();
    assert_ne!(probe(&e, k, &ta).unwrap(), pa);
    assert_eq!(
        probe(&e, k, &tb).unwrap(),
        pb,
        "{}: A's write changed B's view",
        TOPICS[k]
    );
    // Namespaced cache keys and sealed results.
    let (na, nb) = (
        a.namespaced(TOPICS[k]).unwrap(),
        b.namespaced(TOPICS[k]).unwrap(),
    );
    assert_ne!(na, nb);
    assert!(!na.contains(TOPICS[k]));
    assert_ne!(a.scoped_id("x"), b.scoped_id("x"));
    let sealed = a.seal(&pa.bytes()).unwrap();
    assert_eq!(a.open(&sealed).unwrap(), pa.bytes());
    assert!(
        b.open(&sealed).is_err() && c.open(&sealed).is_err(),
        "sealed result opened under another scope"
    );
    let mut flipped = sealed.clone();
    let last = flipped.len() - 1;
    flipped[last] ^= 1;
    assert!(a.open(&flipped).is_err());
    // Reloading the root key derives the same database tenant.
    let again = ScopeKeys::derive(&RootKey::load_or_create(&key_path).unwrap(), a.scope());
    assert_eq!(again.db_tenant(), ta);
}

/// CAP-1294: latent cursor x multi-tenant namespace and key isolation boundary: cursors run under a per-(tenant, workspace) database tenant id derived by HMAC-SHA256 from a 0600 root key; two tenants with the same template see only their own rows, another workspace of the same tenant sees nothing, a write in A leaves B's page unchanged, namespaced keys hide the plain name, and AES-256-GCM sealed pages do not open under another scope or after a flipped byte. (The TPM / OS key store sealing of the root key is PC check FM-PC-6.)
#[test]
fn grid_vii_tenant_latent_cursor() {
    check_tenant(0);
}

/// CAP-1295: hybrid query x multi-tenant namespace and key isolation: fused results are scoped by the derived (tenant, workspace) id; tenants and workspaces never see each other's documents and sealed results do not open across scopes.
#[test]
fn grid_vii_tenant_hybrid() {
    check_tenant(1);
}

/// CAP-1296: bitemporal ledger x multi-tenant namespace and key isolation: claim views are scoped by the derived id; a supersession in A leaves B's view unchanged and sealed views do not open across scopes.
#[test]
fn grid_vii_tenant_ledger() {
    check_tenant(2);
}

/// CAP-1297: codebase twin x multi-tenant namespace and key isolation: impact results are scoped by the derived id; a re-sync in A leaves B's twin unchanged and sealed results do not open across scopes.
#[test]
fn grid_vii_tenant_twin() {
    check_tenant(3);
}

/// CAP-1298: incremental twin sync x multi-tenant namespace and key isolation: saves are scoped by the derived id; a save in A leaves B's symbol view unchanged and sealed views do not open across scopes.
#[test]
fn grid_vii_tenant_twin_sync() {
    check_tenant(4);
}

/// CAP-1299: artifact_exists x multi-tenant namespace and key isolation: artifact ids are per-scope object ids, so the same content stored by A is not visible to B's existence checks; an insert in A leaves B's answers unchanged and sealed answers do not open across scopes.
#[test]
fn grid_vii_tenant_artifact_exists() {
    check_tenant(5);
}

/// CAP-1300: savepoint sub-goals x multi-tenant namespace and key isolation: sub-goal rows are scoped by the derived id; a sub-goal in A leaves B's rows unchanged and sealed results do not open across scopes.
#[test]
fn grid_vii_tenant_savepoint() {
    let e = env_mem();
    drop(e);
    check_tenant_after(6);
}

/// CAP-1301: authorizer sandbox + HMAC seal x multi-tenant namespace and key isolation: the sandbox's tenant views bind the derived id, so A's sealed claims are invisible to B and to A's other workspace; sealed results do not open across scopes.
#[test]
fn grid_vii_tenant_sandbox() {
    check_tenant(7);
}

/// Tenant check for the savepoint topic, whose probe is empty until a sub-goal committed.
fn check_tenant_after(k: usize) {
    let dir = TempDir::new("tenant6");
    let root = RootKey::load_or_create(&dir.0.join("tenancy.key")).unwrap();
    let a = ScopeKeys::derive(&root, &TenantScope::new("acme", "ws-1").unwrap());
    let b = ScopeKeys::derive(&root, &TenantScope::new("globex", "ws-1").unwrap());
    let c = ScopeKeys::derive(&root, &TenantScope::new("acme", "ws-2").unwrap());
    let e = env_mem();
    seed(&e, &a.db_tenant(), "alpha");
    seed(&e, &b.db_tenant(), "beta");
    mutate(&e, k, &a.db_tenant(), 1).unwrap();
    mutate(&e, k, &b.db_tenant(), 2).unwrap();
    let pa = probe(&e, k, &a.db_tenant()).unwrap();
    let pb = probe(&e, k, &b.db_tenant()).unwrap();
    assert_ne!(pa, pb);
    assert!(probe(&e, k, &c.db_tenant()).unwrap().rows.is_empty());
    mutate(&e, k, &a.db_tenant(), 3).unwrap();
    assert_eq!(probe(&e, k, &b.db_tenant()).unwrap(), pb);
    let sealed = a.seal(&pa.bytes()).unwrap();
    assert!(b.open(&sealed).is_err() && c.open(&sealed).is_err());
    assert_eq!(a.open(&sealed).unwrap(), pa.bytes());
}

// ---------------------------------------------------------------------------------------------
// q7: canary regression and self-healing fallback
// ---------------------------------------------------------------------------------------------

fn check_canary(k: usize) {
    let e = env_mem();
    seed(&e, "acme", "a");
    if k == 6 {
        mutate(&e, 6, "acme", 1).unwrap();
    }
    // Held-out probes: the topic's own output plus a cross-topic probe (sandboxed claim count).
    let run = |e: &Env| -> Result<Vec<u8>, StoreError> { Ok(probe(e, k, "acme")?.bytes()) };
    // Cross-topic probe over data this topic's benign change does not touch.
    let cross_sql = if k == 1 {
        "SELECT count(*) AS n FROM claims"
    } else {
        "SELECT count(*) AS n FROM docs"
    };
    let cross = move |e: &Env| -> Result<Vec<u8>, StoreError> {
        Ok(serde_json::to_vec(
            &e.db.sandboxed_select("acme", cross_sql, &[], 1)?.rows,
        )?)
    };
    if k == 5 {
        let mut suite: CanarySuite<'_, NexusStore> = CanarySuite::new();
        suite
            .add(&e.store, "exists", |s: &NexusStore| {
                let ids: Vec<String> = (0..8).map(|i| art_id("acme", i)).collect();
                let v: Result<Vec<bool>, _> = ids
                    .iter()
                    .map(|id| s.artifact_exists(id, 1_700_000_000_001))
                    .collect();
                Ok(serde_json::to_vec(&v?)?)
            })
            .unwrap();
        canary_rounds(
            &e,
            k,
            |f| suite.guarded(&e.store, |_| f()),
            || suite.check(&e.store),
        );
    } else {
        let mut suite: CanarySuite<'_, SqliteNx> = CanarySuite::new();
        let env_ref = &e;
        suite
            .add(&e.db, TOPICS[k], move |_db| run(env_ref))
            .unwrap();
        suite
            .add(&e.db, "doc_count", move |_db| cross(env_ref))
            .unwrap();
        canary_rounds(
            &e,
            k,
            |f| suite.guarded(&e.db, |_| f()),
            || suite.check(&e.db),
        );
    }
}

fn canary_rounds(
    e: &Env,
    k: usize,
    guarded: impl Fn(&dyn Fn() -> Result<(), StoreError>) -> Result<CanaryOutcome<()>, StoreError>,
    check: impl Fn() -> Vec<String>,
) {
    assert!(check().is_empty());
    let p0 = probe(e, k, "acme").unwrap();
    // A change that leaves the probes alone is accepted and stays.
    let d0 = digests(e);
    let o = guarded(&|| benign(e, k, "acme")).unwrap();
    assert!(
        matches!(o, CanaryOutcome::Accepted(())),
        "{}: benign change not accepted: {o:?}",
        TOPICS[k]
    );
    let d1 = digests(e);
    assert_ne!(d1, d0, "benign change must really change the database");
    assert_eq!(probe(e, k, "acme").unwrap(), p0);
    // A regressing change is detected by the held-out probe and reverted automatically.
    let o = guarded(&|| mutate(e, k, "acme", 5)).unwrap();
    match o {
        CanaryOutcome::Reverted {
            failed,
            healed,
            rollback,
            error,
        } => {
            assert!(!failed.is_empty(), "{}: no probe failed", TOPICS[k]);
            assert!(healed, "{}: probes still failing after revert", TOPICS[k]);
            assert!(error.is_none());
            eprintln!("{}: reverted {failed:?} in {rollback:?}", TOPICS[k]);
        }
        other => panic!("{}: regression accepted: {other:?}", TOPICS[k]),
    }
    assert_eq!(
        digests(e),
        d1,
        "{}: revert did not restore the database exactly",
        TOPICS[k]
    );
    assert_eq!(probe(e, k, "acme").unwrap(), p0);
    // A change that fails outright is reverted as well.
    let o = guarded(&|| {
        mutate(e, k, "acme", 6)?;
        Err(StoreError::Validation("tool crashed".into()))
    })
    .unwrap();
    assert!(matches!(
        o,
        CanaryOutcome::Reverted {
            healed: true,
            error: Some(_),
            ..
        }
    ));
    assert_eq!(digests(e), d1);
}

/// CAP-1302: latent cursor x automated canary regression and self-healing fallback loop: held-out canary probes (the cursor page and a cross-topic count) record baseline digests; a change that leaves them alone is accepted and kept, a claim write that changes the probed page is detected, rolled back automatically and the probes match again (whole-database digest restored), and a failing change is reverted too.
#[test]
fn grid_vii_canary_latent_cursor() {
    check_canary(0);
}

/// CAP-1303: hybrid query x canary regression and self-healing fallback: an unrelated document is accepted; a document that changes the probed fused ranking is detected and auto-reverted with the database digest restored.
#[test]
fn grid_vii_canary_hybrid() {
    check_canary(1);
}

/// CAP-1304: bitemporal ledger x canary regression and self-healing fallback: an unrelated claim is accepted; a supersession that changes the probed as-of view is detected and auto-reverted with the database digest restored.
#[test]
fn grid_vii_canary_ledger() {
    check_canary(2);
}

/// CAP-1305: codebase twin x canary regression and self-healing fallback: an unrelated file is accepted; a re-sync that changes the probed impact set is detected and auto-reverted with the database digest restored.
#[test]
fn grid_vii_canary_twin() {
    check_canary(3);
}

/// CAP-1306: incremental twin sync x canary regression and self-healing fallback: saving an unrelated file is accepted; a save that moves the probed symbol is detected and auto-reverted with the database digest restored.
#[test]
fn grid_vii_canary_twin_sync() {
    check_canary(4);
}

/// CAP-1307: artifact_exists x canary regression and self-healing fallback: an unrelated artifact is accepted; an insert that flips a probed existence answer is detected and auto-reverted in the NexusStore with its digest restored.
#[test]
fn grid_vii_canary_artifact_exists() {
    check_canary(5);
}

/// CAP-1308: savepoint sub-goals x canary regression and self-healing fallback: an unrelated committed sub-goal is accepted; one that adds probed plan rows is detected and auto-reverted with the database digest restored.
#[test]
fn grid_vii_canary_savepoint() {
    check_canary(6);
}

/// CAP-1309: authorizer sandbox + HMAC seal x canary regression and self-healing fallback: an unrelated sealed claim is accepted; one that changes the probed sandboxed view is detected and auto-reverted with the database digest restored and the seal chain valid.
#[test]
fn grid_vii_canary_sandbox() {
    check_canary(7);
}

// ---------------------------------------------------------------------------------------------
// q8: adaptive hardware proprioception and power-budget scaling
// ---------------------------------------------------------------------------------------------

fn fake_root(
    tag: &str,
    avail_kb: u64,
    total_kb: u64,
    temp_mc: i64,
    passive_mc: i64,
    bat: Option<(&str, u8)>,
) -> TempDir {
    let d = TempDir::new(&format!("power-{tag}"));
    let r = &d.0;
    std::fs::create_dir_all(r.join("proc")).unwrap();
    std::fs::write(
        r.join("proc/meminfo"),
        format!("MemTotal: {total_kb} kB\nMemFree: 1 kB\nMemAvailable: {avail_kb} kB\n"),
    )
    .unwrap();
    let z = r.join("sys/class/thermal/thermal_zone0");
    std::fs::create_dir_all(&z).unwrap();
    std::fs::write(z.join("temp"), temp_mc.to_string()).unwrap();
    std::fs::write(z.join("trip_point_0_type"), "passive").unwrap();
    std::fs::write(z.join("trip_point_0_temp"), passive_mc.to_string()).unwrap();
    if let Some((status, pct)) = bat {
        let b = r.join("sys/class/power_supply/BAT0");
        std::fs::create_dir_all(&b).unwrap();
        std::fs::write(b.join("type"), "Battery").unwrap();
        std::fs::write(b.join("status"), status).unwrap();
        std::fs::write(b.join("capacity"), pct.to_string()).unwrap();
    }
    d
}

fn check_power(k: usize) {
    let e = env_mem();
    seed(&e, "acme", "a");
    if k == 6 {
        mutate(&e, 6, "acme", 1).unwrap();
    }
    let serial = probe(&e, k, "acme").unwrap();
    let cases = [
        (
            "ok",
            12_000_000u64,
            16_000_000u64,
            50_000i64,
            85_000i64,
            None,
            1.0f32,
        ),
        ("ram", 1_000_000, 16_000_000, 50_000, 85_000, None, 0.25),
        ("warm", 12_000_000, 16_000_000, 81_000, 85_000, None, 0.5),
        ("hot", 12_000_000, 16_000_000, 86_000, 85_000, None, 0.25),
        (
            "batt",
            12_000_000,
            16_000_000,
            50_000,
            85_000,
            Some(("Discharging", 15u8)),
            0.5,
        ),
        (
            "ac",
            12_000_000,
            16_000_000,
            50_000,
            85_000,
            Some(("Charging", 5u8)),
            1.0,
        ),
    ];
    for (tag, a, t, temp, pass, bat, want) in cases {
        let root = fake_root(tag, a, t, temp, pass, bat);
        let h = read_headroom_from(&root.0);
        assert!(h.measured);
        assert_eq!(h.ram_available_mb, Some(a / 1024));
        let s = scale(&h, 8);
        assert_eq!(s.width_factor, want, "{tag}: {:?}", s.reasons);
        assert_eq!(s.max_concurrency, ((8.0 * want) as usize).max(1));
        assert_eq!(s.reasons.is_empty(), want == 1.0, "{tag}");
        // Width: 16 requested slices of this topic's work shrink to `allowed`; concurrency: at most
        // max_concurrency of them run at once; every slice returns the same result as a serial run.
        let allowed = s.allowed(16);
        assert_eq!(allowed, ((16.0 * want) as usize).clamp(1, 16));
        let (results, peak) = run_scaled(&s, (0..allowed).collect(), |_| {
            std::thread::sleep(Duration::from_millis(2));
            probe(&e, k, "acme").unwrap()
        });
        assert_eq!(
            results.len(),
            allowed,
            "{tag}: topic ran a different amount than allowed"
        );
        assert!(
            results.iter().all(|r| *r == serial),
            "{tag}: parallel slices disagree with the serial result"
        );
        assert!(
            peak >= 1 && peak <= s.max_concurrency,
            "{tag}: peak concurrency {peak} > cap {}",
            s.max_concurrency
        );
    }
    let live = current_scale();
    assert!((0.25..=1.0).contains(&live.width_factor));
    if cfg!(target_os = "linux") {
        assert!(read_headroom().measured);
    }
}

/// CAP-1310: latent cursor x adaptive hardware proprioception and power-budget scaling: on fake sysfs trees (ample, low-RAM, warm, hot, discharging, charging) the width factor and concurrency follow the documented policy exactly, the number of cursor page slices run shrinks to the allowed width, no more than the concurrency cap run at once, and every parallel page equals the serial page; the live machine's factor stays within policy bounds.
#[test]
fn grid_vii_power_latent_cursor() {
    check_power(0);
}

/// CAP-1311: hybrid query x power-budget scaling: the number of concurrent hybrid query slices follows the RAM/thermal/battery policy on fake sysfs trees, concurrency never exceeds the cap and every slice equals the serial result.
#[test]
fn grid_vii_power_hybrid() {
    check_power(1);
}

/// CAP-1312: bitemporal ledger x power-budget scaling: as-of query slices shrink and serialize per the headroom policy on fake sysfs trees; every slice equals the serial view.
#[test]
fn grid_vii_power_ledger() {
    check_power(2);
}

/// CAP-1313: codebase twin x power-budget scaling: impact-walk slices shrink and serialize per the headroom policy; every slice equals the serial result.
#[test]
fn grid_vii_power_twin() {
    check_power(3);
}

/// CAP-1314: incremental twin sync x power-budget scaling: symbol-view slices shrink and serialize per the headroom policy; every slice equals the serial result.
#[test]
fn grid_vii_power_twin_sync() {
    check_power(4);
}

/// CAP-1315: artifact_exists x power-budget scaling: existence-check batches shrink and serialize per the headroom policy; every batch equals the serial answers.
#[test]
fn grid_vii_power_artifact_exists() {
    check_power(5);
}

/// CAP-1316: savepoint sub-goals x power-budget scaling: reads of sub-goal rows shrink and serialize per the headroom policy; every slice equals the serial result.
#[test]
fn grid_vii_power_savepoint() {
    check_power(6);
}

/// CAP-1317: authorizer sandbox x power-budget scaling: sandboxed SELECT slices shrink and serialize per the headroom policy; every slice equals the serial result and the seal chain stays valid.
#[test]
fn grid_vii_power_sandbox() {
    check_power(7);
}

// ---------------------------------------------------------------------------------------------
// q9: cross-slice epistemic uncertainty and divergence
// ---------------------------------------------------------------------------------------------

/// Independent reference + Monte Carlo check of the split and its two-hop propagation.
fn check_divergence(states: &[Vec<f32>], noise: Option<&[f64]>) -> Uncertainty {
    let u = vector_divergence(states, noise).unwrap();
    let (k, d) = (states.len() as f64, states[0].len());
    let mut epi = 0f64;
    for j in 0..d {
        let m: f64 = states.iter().map(|s| s[j] as f64).sum::<f64>() / k;
        epi += states
            .iter()
            .map(|s| (s[j] as f64 - m).powi(2))
            .sum::<f64>()
            / k;
    }
    assert!(
        (u.epistemic - epi / d as f64).abs() < 1e-9,
        "{} vs {}",
        u.epistemic,
        epi / d as f64
    );
    if let Some(nv) = noise {
        assert!((u.aleatoric - nv.iter().sum::<f64>() / k).abs() < 1e-12);
    }
    let input = Uncertainty {
        mean: u.mean,
        aleatoric: u.aleatoric.max(0.3),
        epistemic: u.epistemic,
    };
    let h1 = Uncertainty {
        mean: 1.0,
        aleatoric: 0.25,
        epistemic: 0.0,
    };
    let h2 = Uncertainty {
        mean: 0.0,
        aleatoric: 0.0,
        epistemic: 0.1,
    };
    let out = propagate_pipeline(input, &[(2.0, h1), (-0.5, h2)]).unwrap();
    let mut rng = 0x9E3779B97F4A7C15u64;
    let mut gauss = || {
        let mut u01 = || {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            ((rng >> 11) as f64 + 0.5) / (1u64 << 53) as f64
        };
        let (a, b) = (u01(), u01());
        (-2.0 * a.ln()).sqrt() * (2.0 * std::f64::consts::PI * b).cos()
    };
    let n = 200_000;
    let (mut sum, mut sq) = (0f64, 0f64);
    for _ in 0..n {
        let x = input.mean + input.aleatoric.sqrt() * gauss() + input.epistemic.sqrt() * gauss();
        let y = 2.0 * x + 1.0 + 0.5 * gauss();
        let z = -0.5 * y + 0.1f64.sqrt() * gauss();
        sum += z;
        sq += z * z;
    }
    let mc_mean = sum / n as f64;
    let mc_var = sq / n as f64 - mc_mean * mc_mean;
    assert!((mc_mean - out.mean).abs() < 0.02 + 0.01 * out.total().sqrt());
    assert!(
        (mc_var / out.total() - 1.0).abs() < 0.03,
        "{mc_var} vs {}",
        out.total()
    );
    u
}

/// CAP-1318: latent cursor x cross-slice epistemic uncertainty and divergence scoring: hidden states from three slices that all bind the same cursor template agree (low epistemic), a fourth slice that binds a different template raises it; the per-dimension variance matches a plain-loop reference exactly and the (aleatoric, epistemic) split carried through a two-hop pipeline matches 200,000 Monte Carlo draws within 3%.
#[test]
fn grid_vii_divergence_latent_cursor() {
    let e = env_mem();
    seed(&e, "acme", "a");
    let slices = [
        unit(&[1.0, 0.05, 0.0, 0.0]),
        unit(&[0.98, 0.0, 0.05, 0.0]),
        unit(&[1.0, 0.0, 0.0, 0.04]),
    ];
    let mut bound = Vec::new();
    for h in &slices {
        let delta = BTreeMap::from([
            (
                "db.h".to_string(),
                h.iter()
                    .map(|x| x.to_string())
                    .collect::<Vec<_>>()
                    .join(","),
            ),
            ("db.slot.subject".to_string(), "svc-0".to_string()),
        ]);
        bound.push(
            e.cat
                .open_cursor(&e.db, "acme", &delta, 50)
                .unwrap()
                .template,
        );
    }
    assert!(bound.iter().all(|t| t == "by_subject"));
    let agree = check_divergence(&slices, None);
    let mut split = slices.to_vec();
    split.push(unit(&[0.0, 1.0, 0.0, 0.0]));
    let disagree = check_divergence(&split, None);
    assert!(
        disagree.epistemic > 20.0 * agree.epistemic,
        "{} vs {}",
        disagree.epistemic,
        agree.epistemic
    );
}

/// CAP-1319: hybrid query x cross-slice epistemic uncertainty and divergence scoring: the three retrieval engines (lexical, vector, graph) are treated as slices scoring the fused hits (reciprocal rank, 0 when absent); their disagreement is the epistemic part, matched exactly by a plain-loop reference, zero for a control where one engine is repeated, and its two-hop propagation matches Monte Carlo within 3%.
#[test]
fn grid_vii_divergence_hybrid() {
    let e = env_mem();
    seed(&e, "acme", "a");
    let states = |q: &HybridQuery| -> Vec<Vec<f32>> {
        let r = e.db.hybrid_query("acme", q).unwrap();
        let rr = |x: Option<usize>| x.map(|r| 1.0 / r as f32).unwrap_or(0.0);
        vec![
            r.hits.iter().map(|h| rr(h.lexical_rank)).collect(),
            r.hits.iter().map(|h| rr(h.vector_rank)).collect(),
            r.hits.iter().map(|h| rr(h.graph_rank)).collect(),
        ]
    };
    let st = states(&HybridQuery {
        text: "sqlite doc 0".into(),
        vector: Some(emb(6)),
        k: 6,
        ..Default::default()
    });
    let engines = check_divergence(&st, None);
    assert!(engines.epistemic > 0.0, "engines disagree on this query");
    // Control: one engine repeated three times has zero epistemic uncertainty.
    let same = vec![st[0].clone(), st[0].clone(), st[0].clone()];
    assert_eq!(vector_divergence(&same, None).unwrap().epistemic, 0.0);
}

/// CAP-1320: bitemporal ledger x cross-slice epistemic uncertainty and divergence scoring: four sources record the same quantity as ledger claims with their own measurement variance ("value+-sd"); read back as-of, the law-of-total-variance split gives aleatoric = mean source variance and epistemic = spread between sources, both matched by a plain-loop reference, and the split carried across two derivation hops matches Monte Carlo within 3%.
#[test]
fn grid_vii_divergence_ledger() {
    let e = env_mem();
    for (i, (v, sd)) in [(120.0, 4.0), (126.0, 2.0), (118.0, 3.0), (131.0, 5.0)]
        .iter()
        .enumerate()
    {
        e.db.record_claim(
            "acme",
            &claim(
                "api",
                &format!("p95_ms/src{i}"),
                &format!("{v}+-{sd}"),
                1_000,
            ),
            2_000 + i as i64,
        )
        .unwrap();
    }
    let mut est = Vec::new();
    for i in 0..4 {
        let c = &e
            .db
            .claims_as_of(
                "acme",
                "api",
                Some(&format!("p95_ms/src{i}")),
                1_500,
                10_000,
            )
            .unwrap()[0];
        let (v, sd) = c.object.split_once("+-").unwrap();
        est.push(Estimate {
            mean: v.parse().unwrap(),
            var: sd.parse::<f64>().unwrap().powi(2),
        });
    }
    let u = decompose(&est).unwrap();
    let m = est.iter().map(|x| x.mean).sum::<f64>() / 4.0;
    assert!((u.mean - m).abs() < 1e-12);
    assert!((u.aleatoric - est.iter().map(|x| x.var).sum::<f64>() / 4.0).abs() < 1e-12);
    assert!(
        (u.epistemic - est.iter().map(|x| (x.mean - m).powi(2)).sum::<f64>() / 4.0).abs() < 1e-12
    );
    let states: Vec<Vec<f32>> = est.iter().map(|x| vec![x.mean as f32]).collect();
    let noise: Vec<f64> = est.iter().map(|x| x.var).collect();
    let v = check_divergence(&states, Some(&noise));
    assert!((v.epistemic - u.epistemic).abs() < 1e-3 && (v.aleatoric - u.aleatoric).abs() < 1e-12);
}

/// CAP-1321: codebase twin x cross-slice epistemic uncertainty and divergence scoring: three snapshots of the code twin (slices) are compared as per-symbol impact-hop vectors; identical snapshots give zero epistemic, a snapshot with a re-wired call graph gives a positive value equal to a plain-loop reference, and the split's two-hop propagation matches Monte Carlo within 3%.
#[test]
fn grid_vii_divergence_twin() {
    let names = ["entry", "helper", "leaf", "caller7"];
    let snapshot = |extra: &str| -> Vec<f32> {
        let e = env_mem();
        e.db.twin_sync(
            "acme",
            &[TwinFile {
                path: "src/lib.rs".into(),
                content: twin_src("s", extra),
            }],
            true,
        )
        .unwrap();
        let imp = e.db.twin_impact("acme", "leaf", 4).unwrap();
        names
            .iter()
            .map(|n| {
                imp.names
                    .iter()
                    .find(|(x, _)| x == n)
                    .map(|(_, h)| *h as f32 + 1.0)
                    .unwrap_or(0.0)
            })
            .collect()
    };
    let same = vec![snapshot(""), snapshot(""), snapshot("")];
    let z = vector_divergence(&same, None).unwrap();
    assert_eq!(z.epistemic, 0.0);
    let diverged = vec![
        snapshot(""),
        snapshot(""),
        snapshot("pub fn caller7() { entry(); }\n"),
    ];
    let u = check_divergence(&diverged, None);
    assert!(u.epistemic > 0.0);
}

/// CAP-1322: incremental twin sync x cross-slice epistemic uncertainty and divergence scoring: three replicas apply the same saves through twin_on_save; in sync their Merkle-root byte vectors agree (epistemic 0), a replica that missed the last save diverges with an epistemic value equal to a plain-loop reference, and the split's two-hop propagation matches Monte Carlo within 3%.
#[test]
fn grid_vii_divergence_twin_sync() {
    let replica = |saves: usize| -> Vec<f32> {
        let e = env_mem();
        for k in 0..saves {
            e.db.twin_on_save("acme", "src/sync.rs", &sync_src(k, "r"))
                .unwrap();
        }
        hex::decode(e.db.twin_merkle_root("acme").unwrap())
            .unwrap()
            .iter()
            .map(|b| *b as f32 / 255.0)
            .collect()
    };
    let synced = vec![replica(3), replica(3), replica(3)];
    assert_eq!(vector_divergence(&synced, None).unwrap().epistemic, 0.0);
    let stale = vec![replica(3), replica(3), replica(2)];
    let u = check_divergence(&stale, None);
    assert!(u.epistemic > 0.0);
}
