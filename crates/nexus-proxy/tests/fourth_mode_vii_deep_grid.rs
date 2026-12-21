// =============================================================================
// Security references in this file: CWE-20, CWE-345, CWE-22 (cited in the comments below).
//
// File: crates/nexus-proxy/tests/fourth_mode_vii_deep_grid.rs
// Purpose: Fourth mode Domain VII deep-expansion grid rows CAP-7861..8860 through the shared
//          deep-grid harness (crates/nexus-runtime/src/fourth_mode_deep_grid.rs, doc
//          docs/features/fourth-mode-deep-grid-harness.md). Five SQLite-NX engines, one per deep
//          topic, each in eight distinct configurations (copies #1..#8). Every input byte runs a
//          real database operation on the copy's own in-memory SQLite-NX / NexusStore:
//            topic 0  latent cursor          pages a registered cursor template over the claim
//                                            ledger (subject and offset from the byte); every
//                                            4th byte records a new sealed claim first
//            topic 1  hybrid co-processor    FTS5 BM25 + vector + graph query (term and query
//                                            vector from the byte); every 5th byte adds a document
//            topic 2  codebase twin          incremental on-save sync of one source file built
//                                            from the byte, then a reverse-call impact query
//            topic 3  artifact_exists +      bytes fill a buffer that the Airlock intercepts as an
//                     4-mode Airlock slicer  archived artifact; each byte runs a zero-BLOB
//                                            existence check and one of the four slice modes
//                                            (lines, jsonpath, section, regex)
//            topic 4  authorizer sandbox +   a sandboxed SELECT over sealed claims (predicate
//                     row HMAC seal          from the byte); every 3rd byte records a claim and
//                                            every 8th re-verifies the whole HMAC seal chain
//          The database result of each byte also drives an 8-float recurrent state through an
//          8 x 8 weight matrix (as in the other domains' grids), so the ternary, SSM, canary and
//          quarantine columns have real weights and state to act on. Saved state holds the
//          weights, the recurrent state and the topic's database contents (the operations that
//          changed it); loading rebuilds a fresh database from them and is refused when they do
//          not validate.
//          Each test covers one (topic, column) for all eight copies; its first doc line lists
//          the eight ids. Column 24 (60 Hz telemetry) is checked here against the store's
//          telemetry bus (crates/nexus-store/src/telemetry.rs): every database operation of the
//          run is accounted for in the delivered events. Columns 2 (io_uring / IoRing prefetch),
//          12 (Airlock >250-token interception) and 13 (512-D anchors) use the checks in
//          nexus-runtime's fourth_mode_world_swe_deep.rs; each output byte is written as one
//          three-letter word so outputs are text. Column 16 (WebGPU / Vulkan) runs only on the
//          owner's PC with their yes (GPU rule), so its 40 ids stay open.
// Security: test-only, synthetic data. Exercises tamper, cross-tenant, gate and quarantine
//          refusals through the harness; state loads are validated (CWE-20).
// Dependencies: nexus-proxy's nexus-store (sqlite-nx) and nexus-airlock, nexus-runtime
//          (dev-dependency), serde_json, sha2.
// =============================================================================

use nexus_airlock::{Airlock, AirlockOutcome};
use nexus_runtime::error::{Result, RuntimeError};
use nexus_runtime::fourth_mode_deep_grid::*;
use nexus_runtime::fourth_mode_world_swe_deep::{
    check_airlock_interception, check_anchor_alignment, check_prefetch,
};
use nexus_store::sqlite_nx::cursor::{CursorCatalog, CursorTemplate, SlotType};
use nexus_store::sqlite_nx::hybrid::HybridQuery;
use nexus_store::sqlite_nx::ledger::ClaimInput;
use nexus_store::sqlite_nx::SqliteNx;
use nexus_store::{telemetry, NexusStore};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::sync::{Mutex, MutexGuard};
use std::time::Duration;

const D: usize = 8;
const DOMAIN: u8 = 7;
const T: &str = "grid";
const KEY: &[u8] = b"fmv-deep-grid-seal-key-0123456789abc";

fn err(m: impl Into<String>) -> RuntimeError {
    RuntimeError::InvalidInput(m.into())
}

fn db_err(e: nexus_store::StoreError) -> RuntimeError {
    err(format!("db: {e}"))
}

/// The store's telemetry bus is process-wide: tests in this file run one at a time so the
/// telemetry column sees only its own engine's events.
fn serial() -> MutexGuard<'static, ()> {
    static L: Mutex<()> = Mutex::new(());
    L.lock().unwrap_or_else(|e| e.into_inner())
}

fn weights(seed: u64) -> Vec<f32> {
    let mut s = 0x9E37_79B9_7F4A_7C15u64 ^ seed.wrapping_mul(0x2545_F491_4F6C_DD1D);
    (0..D * D)
        .map(|_| {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            ((s >> 40) as f32 / (1u64 << 24) as f32 - 0.5) * 0.6
        })
        .collect()
}

fn unit(v: &[f32]) -> Vec<f32> {
    let n = v.iter().map(|x| x * x).sum::<f32>().sqrt().max(1e-6);
    v.iter().map(|x| x / n).collect()
}

/// Deterministic 8-D embedding of a small integer.
fn emb(i: usize) -> Vec<f32> {
    unit(
        &(0..8)
            .map(|j| {
                if j == i % 8 {
                    1.0
                } else {
                    0.1 + 0.05 * ((i + j) % 3) as f32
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

/// One byte summarising some bytes (FNV-1a folded), used to turn a database answer into the
/// engine's output byte.
fn fold(bytes: &[u8]) -> u8 {
    let mut h = 0xcbf2_9ce4_8422_2325u64;
    for b in bytes {
        h ^= *b as u64;
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    (h ^ (h >> 32) ^ (h >> 16) ^ (h >> 8)) as u8
}

/// The engine's output alphabet: each result byte becomes one distinct three-letter word
/// (16 x 4 x 4 = 256 words, none a stop word and none ending in `s`), so outputs are text the
/// Airlock and the 512-D anchor columns can read.
fn word(r: u8) -> [u8; 3] {
    const C1: &[u8; 16] = b"bdfghjklmnprtvwz";
    const V: &[u8; 4] = b"aeiu";
    const C2: &[u8; 4] = b"kmrp";
    [
        C1[(r >> 4) as usize],
        V[((r >> 2) & 3) as usize],
        C2[(r & 3) as usize],
    ]
}

const WORDS: [&str; 12] = [
    "ledger", "timeout", "cache", "replica", "vector", "graph", "index", "commit", "shard",
    "token", "cursor", "seal",
];

/// Topic-specific database substrate (the real operation behind each input byte).
enum Sub {
    Cursor {
        db: SqliteNx,
        cat: CursorCatalog,
        subjects: usize,
        page: usize,
        added: Vec<u8>,
        opens: u64,
    },
    Hybrid {
        db: SqliteNx,
        docs: usize,
        k: usize,
        added: Vec<u8>,
        queries: u64,
    },
    Twin {
        db: SqliteNx,
        slots: usize,
        files: BTreeMap<String, String>,
        syncs: u64,
        impacts: u64,
    },
    Slicer {
        store: NexusStore,
        airlock: Airlock,
        chunk: usize,
        buf: Vec<u8>,
        payloads: Vec<String>,
        last: String,
        checks: u64,
    },
    Sandbox {
        db: SqliteNx,
        preds: usize,
        cap: usize,
        added: Vec<u8>,
        selects: u64,
    },
}

struct DbEngine {
    topic: u8,
    copy: u8,
    cfg: DeepConfig,
    name: String,
    w: Vec<f32>,
    w_ref: Vec<f32>,
    h: Vec<f32>,
    sub: Sub,
}

fn cursor_db(
    copy: u8,
    subjects: usize,
    added: &[u8],
) -> std::result::Result<(SqliteNx, CursorCatalog), nexus_store::StoreError> {
    let db = SqliteNx::open_in_memory(KEY)?;
    for i in 0..(3 * subjects + copy as usize) {
        db.record_claim(
            T,
            &claim(
                &format!("svc-{}", i % subjects),
                "latency_ms",
                &format!("v{i:03}"),
                100 + i as i64,
            ),
            1_000,
        )?;
    }
    for (k, b) in added.iter().enumerate() {
        db.record_claim(
            T,
            &claim(
                &format!("svc-{}", *b as usize % subjects),
                "latency_ms",
                &format!("x{b:03}"),
                500 + k as i64,
            ),
            2_000 + k as i64,
        )?;
    }
    let cat = CursorCatalog::default();
    cat.register(
        &db,
        T,
        CursorTemplate {
            name: "by_subject".into(),
            sql: "SELECT object, valid_from FROM claims WHERE subject = ?1 ORDER BY valid_from, object".into(),
            slots: vec![("subject".into(), SlotType::Text)],
            key: unit(&[1.0, 0.0, 0.0, 0.0]),
        },
    )?;
    Ok((db, cat))
}

fn hybrid_db(docs: usize, added: &[u8]) -> std::result::Result<SqliteNx, nexus_store::StoreError> {
    let db = SqliteNx::open_in_memory(KEY)?;
    for i in 0..docs {
        db.put_doc(
            T,
            &format!("d{i:02}"),
            &format!(
                "{} {} note {i}",
                WORDS[i % WORDS.len()],
                WORDS[(i * 5 + 1) % WORDS.len()]
            ),
            Some(&emb(i)),
            0,
            None,
            100,
        )?;
    }
    for i in 0..docs.saturating_sub(1) {
        db.link_docs(T, &format!("d{i:02}"), &format!("d{:02}", i + 1), "links")?;
    }
    for (k, b) in added.iter().enumerate() {
        db.put_doc(
            T,
            &format!("n{k:03}"),
            &format!("{} fresh {b}", WORDS[*b as usize % WORDS.len()]),
            Some(&emb(*b as usize)),
            0,
            None,
            200 + k as i64,
        )?;
    }
    Ok(db)
}

/// Source of twin slot `slot` written for byte `b`: a three-function chain whose names depend on
/// the byte, plus a call into the shared `base` function.
fn twin_src(slot: usize, b: u8) -> String {
    let g = b % 7;
    format!("pub fn s{slot}_top() {{ s{slot}_mid(); }}\npub fn s{slot}_mid() {{ g{g}(); }}\npub fn g{g}() {{ base(); }}\npub fn base() {{}}\n")
}

fn twin_db(
    files: &BTreeMap<String, String>,
) -> std::result::Result<SqliteNx, nexus_store::StoreError> {
    let db = SqliteNx::open_in_memory(KEY)?;
    let list: Vec<nexus_store::sqlite_nx::twin::TwinFile> = files
        .iter()
        .map(|(p, c)| nexus_store::sqlite_nx::twin::TwinFile {
            path: p.clone(),
            content: c.clone(),
        })
        .collect();
    if !list.is_empty() {
        db.twin_sync(T, &list, true)?;
    }
    Ok(db)
}

/// Payload the slicer archives for one full buffer: Markdown with two sections, numbered lines
/// and an embedded JSON-looking line, long enough to pass the copy's token threshold.
fn slicer_payload(n: usize, buf: &[u8]) -> String {
    let nums: Vec<String> = buf.iter().map(|b| b.to_string()).collect();
    format!(
        "# batch {n}\nvalues {}\nsum {}\n## detail\n{}\nend of batch {n} with words {} {} {}\n",
        nums.join(" "),
        buf.iter().map(|b| *b as u64).sum::<u64>(),
        nums.iter()
            .enumerate()
            .map(|(i, v)| format!("row {i} = {v}"))
            .collect::<Vec<_>>()
            .join("\n"),
        WORDS[n % 12],
        WORDS[(n + 3) % 12],
        WORDS[(n + 7) % 12]
    )
}

fn slicer_store(threshold: usize, payloads: &[String]) -> Result<(NexusStore, Airlock, String)> {
    let store = NexusStore::open_in_memory().map_err(db_err)?;
    let airlock = Airlock::with_threshold(threshold);
    let mut last = String::new();
    for p in payloads {
        match airlock
            .intercept("grid:batch", "{}", p.as_bytes(), None, &store)
            .map_err(|e| err(format!("airlock: {e}")))?
        {
            AirlockOutcome::Intercepted { artifact_id, .. } => last = artifact_id,
            _ => return Err(err("airlock: payload was not intercepted")),
        }
    }
    Ok((store, airlock, last))
}

fn sandbox_db(
    copy: u8,
    preds: usize,
    added: &[u8],
) -> std::result::Result<SqliteNx, nexus_store::StoreError> {
    let db = SqliteNx::open_in_memory(KEY)?;
    for i in 0..(4 + copy as usize * 2) {
        db.record_claim(
            T,
            &claim(
                &format!("host-{i}"),
                &format!("p{}", i % preds),
                &format!("o{i:03}"),
                10 + i as i64,
            ),
            1_000,
        )?;
    }
    for (k, b) in added.iter().enumerate() {
        db.record_claim(
            T,
            &claim(
                &format!("add-{k}"),
                &format!("p{}", *b as usize % preds),
                &format!("a{b:03}"),
                50 + k as i64,
            ),
            3_000 + k as i64,
        )?;
    }
    Ok(db)
}

impl DbEngine {
    fn new(topic: u8, copy: u8) -> Self {
        let mut params = BTreeMap::new();
        params.insert("topic".into(), topic as f64);
        let c = copy as usize;
        let sub = match topic {
            0 => {
                let (subjects, page) = (2 + c % 3, 1 + c);
                params.insert("subjects".into(), subjects as f64);
                params.insert("page".into(), page as f64);
                let (db, cat) = cursor_db(copy, subjects, &[]).unwrap();
                Sub::Cursor {
                    db,
                    cat,
                    subjects,
                    page,
                    added: vec![],
                    opens: 0,
                }
            }
            1 => {
                let (docs, k) = (5 + c, 1 + c % 4);
                params.insert("docs".into(), docs as f64);
                params.insert("k".into(), k as f64);
                Sub::Hybrid {
                    db: hybrid_db(docs, &[]).unwrap(),
                    docs,
                    k,
                    added: vec![],
                    queries: 0,
                }
            }
            2 => {
                let slots = 1 + c;
                params.insert("slots".into(), slots as f64);
                Sub::Twin {
                    db: twin_db(&BTreeMap::new()).unwrap(),
                    slots,
                    files: BTreeMap::new(),
                    syncs: 0,
                    impacts: 0,
                }
            }
            3 => {
                let (chunk, threshold) = (3 + c, 4 + c);
                params.insert("chunk".into(), chunk as f64);
                params.insert("threshold_tokens".into(), threshold as f64);
                let (store, airlock, last) = slicer_store(threshold, &[]).unwrap();
                Sub::Slicer {
                    store,
                    airlock,
                    chunk,
                    buf: vec![],
                    payloads: vec![],
                    last,
                    checks: 0,
                }
            }
            _ => {
                let (preds, cap) = (2 + c % 4, 1 + c);
                params.insert("predicates".into(), preds as f64);
                params.insert("row_cap".into(), cap as f64);
                Sub::Sandbox {
                    db: sandbox_db(copy, preds, &[]).unwrap(),
                    preds,
                    cap,
                    added: vec![],
                    selects: 0,
                }
            }
        };
        let w = weights(700 + topic as u64 * 16 + copy as u64);
        Self {
            topic,
            copy,
            cfg: DeepConfig {
                copy,
                seed: 7_000 + topic as u64 * 100 + copy as u64,
                params,
            },
            name: format!("sqlite-nx topic {topic} #{copy}"),
            w_ref: w.clone(),
            w,
            h: vec![0.0; D],
            sub,
        }
    }

    /// One real database operation for one input byte; returns the result byte.
    fn op(&mut self, b: u8) -> Result<u8> {
        let copy = self.copy;
        match &mut self.sub {
            Sub::Cursor {
                db,
                cat,
                subjects,
                page,
                added,
                opens,
            } => {
                if b.is_multiple_of(4) {
                    let k = added.len();
                    db.record_claim(
                        T,
                        &claim(
                            &format!("svc-{}", b as usize % *subjects),
                            "latency_ms",
                            &format!("x{b:03}"),
                            500 + k as i64,
                        ),
                        2_000 + k as i64,
                    )
                    .map_err(db_err)?;
                    added.push(b);
                }
                let delta = BTreeMap::from([
                    ("db.template".to_string(), "by_subject".to_string()),
                    (
                        "db.slot.subject".to_string(),
                        format!("svc-{}", b as usize % *subjects),
                    ),
                    ("db.offset".to_string(), ((b as usize / 7) % 3).to_string()),
                ]);
                let c = cat.open_cursor(db, T, &delta, *page).map_err(db_err)?;
                *opens += 1;
                let flat = serde_json::to_vec(&c.rows).map_err(|e| err(e.to_string()))?;
                Ok(fold(&flat) ^ (c.rows.len() as u8) ^ (c.next_offset.is_some() as u8))
            }
            Sub::Hybrid {
                db,
                k,
                added,
                queries,
                ..
            } => {
                if b.is_multiple_of(5) {
                    let n = added.len();
                    db.put_doc(
                        T,
                        &format!("n{n:03}"),
                        &format!("{} fresh {b}", WORDS[b as usize % WORDS.len()]),
                        Some(&emb(b as usize)),
                        0,
                        None,
                        200 + n as i64,
                    )
                    .map_err(db_err)?;
                    added.push(b);
                }
                let q = HybridQuery {
                    text: WORDS[b as usize % WORDS.len()].into(),
                    vector: Some(emb(b as usize / 3)),
                    k: *k,
                    ..Default::default()
                };
                let r = db.hybrid_query(T, &q).map_err(db_err)?;
                *queries += 1;
                let ids: Vec<&str> = r.hits.iter().map(|h| h.doc_id.as_str()).collect();
                Ok(fold(ids.join(",").as_bytes()) ^ (r.hits.len() as u8) << 4)
            }
            Sub::Twin {
                db,
                slots,
                files,
                syncs,
                impacts,
            } => {
                let slot = b as usize % *slots;
                let path = format!("src/s{slot}.rs");
                let src = twin_src(slot, b);
                db.twin_on_save(T, &path, &src).map_err(db_err)?;
                files.insert(path, src);
                *syncs += 1;
                let imp = db.twin_impact(T, "base", 4).map_err(db_err)?;
                *impacts += 1;
                let mut names: Vec<String> =
                    imp.names.iter().map(|(n, d)| format!("{n}:{d}")).collect();
                names.sort();
                Ok(fold(names.join(",").as_bytes()))
            }
            Sub::Slicer {
                store,
                airlock,
                chunk,
                buf,
                payloads,
                last,
                checks,
            } => {
                buf.push(b);
                if buf.len() >= *chunk {
                    let p = slicer_payload(payloads.len(), buf);
                    match airlock
                        .intercept("grid:batch", "{}", p.as_bytes(), None, store)
                        .map_err(|e| err(format!("airlock: {e}")))?
                    {
                        AirlockOutcome::Intercepted { artifact_id, .. } => *last = artifact_id,
                        _ => return Err(err("airlock: payload was not intercepted")),
                    }
                    payloads.push(p);
                    buf.clear();
                }
                if last.is_empty() {
                    return Ok(b ^ 0x5a);
                }
                // Odd bytes ask for an id that was never archived: the zero-BLOB check must say no.
                let probe = if b.is_multiple_of(2) {
                    last.clone()
                } else {
                    hex::encode(Sha256::digest([b, copy]))
                };
                let exists = store
                    .artifact_exists(&probe, 1_700_000_000_000)
                    .map_err(db_err)?;
                *checks += 1;
                if exists != b.is_multiple_of(2) {
                    return Err(err("artifact_exists disagrees with what was archived"));
                }
                let q = match b % 4 {
                    0 => "lines:1-2".to_string(),
                    1 => "section:detail".to_string(),
                    2 => format!("regex:row {}", b % 3),
                    _ => "$.values".to_string(),
                };
                let sliced = match Airlock::query_artifact(store, last, &q, 1_700_000_000_000) {
                    Ok(r) => fold(r.matched_content.as_bytes()),
                    Err(_) => 0xee,
                };
                Ok(sliced ^ exists as u8)
            }
            Sub::Sandbox {
                db,
                preds,
                cap,
                added,
                selects,
            } => {
                if b.is_multiple_of(3) {
                    let k = added.len();
                    db.record_claim(
                        T,
                        &claim(
                            &format!("add-{k}"),
                            &format!("p{}", b as usize % *preds),
                            &format!("a{b:03}"),
                            50 + k as i64,
                        ),
                        3_000 + k as i64,
                    )
                    .map_err(db_err)?;
                    added.push(b);
                }
                let r = db
                    .sandboxed_select(
                        T,
                        "SELECT subject, object FROM claims WHERE predicate = ?1 ORDER BY object",
                        &[json!(format!("p{}", b as usize % *preds))],
                        *cap,
                    )
                    .map_err(db_err)?;
                *selects += 1;
                if selects.is_multiple_of(8) {
                    let rep = db.verify_chain(T).map_err(db_err)?;
                    if !rep.broken.is_empty() {
                        return Err(err("seal chain broken"));
                    }
                }
                Ok(
                    fold(&serde_json::to_vec(&r.rows).map_err(|e| err(e.to_string()))?)
                        ^ r.truncated as u8,
                )
            }
        }
    }

    fn sub_json(&self) -> Value {
        match &self.sub {
            Sub::Cursor { added, opens, .. } => json!({"added": added, "opens": opens}),
            Sub::Hybrid { added, queries, .. } => json!({"added": added, "queries": queries}),
            Sub::Twin {
                files,
                syncs,
                impacts,
                ..
            } => json!({"files": files, "syncs": syncs, "impacts": impacts}),
            Sub::Slicer {
                buf,
                payloads,
                last,
                checks,
                ..
            } => json!({"buf": buf, "payloads": payloads, "last": last, "checks": checks}),
            Sub::Sandbox { added, selects, .. } => json!({"added": added, "selects": selects}),
        }
    }

    /// Rebuilds the topic's database from saved state. SECURITY: every field is type- and
    /// range-checked and the rebuilt database must reproduce the saved artifact id (CWE-20, CWE-345).
    fn load_sub(&mut self, v: &Value) -> Result<()> {
        let u = |k: &str| {
            v.get(k)
                .and_then(Value::as_u64)
                .ok_or_else(|| err(format!("state: {k}")))
        };
        let bytes = |k: &str| -> Result<Vec<u8>> {
            v.get(k)
                .and_then(Value::as_array)
                .ok_or_else(|| err(format!("state: {k}")))?
                .iter()
                .map(|x| {
                    x.as_u64()
                        .filter(|n| *n < 256)
                        .map(|n| n as u8)
                        .ok_or_else(|| err("state: byte"))
                })
                .collect()
        };
        let copy = self.copy;
        match &mut self.sub {
            Sub::Cursor {
                db,
                cat,
                subjects,
                added,
                opens,
                ..
            } => {
                let a = bytes("added")?;
                let (d, c) = cursor_db(copy, *subjects, &a).map_err(db_err)?;
                (*db, *cat, *added, *opens) = (d, c, a, u("opens")?);
            }
            Sub::Hybrid {
                db,
                docs,
                added,
                queries,
                ..
            } => {
                let a = bytes("added")?;
                *db = hybrid_db(*docs, &a).map_err(db_err)?;
                (*added, *queries) = (a, u("queries")?);
            }
            Sub::Twin {
                db,
                slots,
                files,
                syncs,
                impacts,
            } => {
                let f: BTreeMap<String, String> = serde_json::from_value(
                    v.get("files").cloned().ok_or_else(|| err("state: files"))?,
                )
                .map_err(|_| err("state: files"))?;
                // SECURITY: only this copy's slot paths are accepted (CWE-22, CWE-20).
                if f.len() > *slots
                    || f.keys()
                        .any(|p| !(0..*slots).any(|s| p == &format!("src/s{s}.rs")))
                {
                    return Err(err("state: unknown twin path"));
                }
                *db = twin_db(&f).map_err(db_err)?;
                (*files, *syncs, *impacts) = (f, u("syncs")?, u("impacts")?);
            }
            Sub::Slicer {
                store,
                airlock,
                chunk,
                buf,
                payloads,
                last,
                checks,
            } => {
                let b = bytes("buf")?;
                if b.len() >= *chunk {
                    return Err(err("state: buffer longer than a chunk"));
                }
                let p: Vec<String> = serde_json::from_value(
                    v.get("payloads")
                        .cloned()
                        .ok_or_else(|| err("state: payloads"))?,
                )
                .map_err(|_| err("state: payloads"))?;
                let want = v
                    .get("last")
                    .and_then(Value::as_str)
                    .ok_or_else(|| err("state: last"))?
                    .to_string();
                let threshold = 1 + copy as usize + 3;
                let (s, a, l) = slicer_store(threshold, &p)?;
                // SECURITY: the archive is content-addressed; a saved id that the payloads do not
                // reproduce means the state was altered (CWE-345).
                if l != want {
                    return Err(err("state: artifact id does not match its payloads"));
                }
                (*store, *airlock, *buf, *payloads, *last, *checks) = (s, a, b, p, l, u("checks")?);
            }
            Sub::Sandbox {
                db,
                preds,
                added,
                selects,
                ..
            } => {
                let a = bytes("added")?;
                *db = sandbox_db(copy, *preds, &a).map_err(db_err)?;
                (*added, *selects) = (a, u("selects")?);
            }
        }
        Ok(())
    }

    /// Telemetry topic, id and how many publishes this engine has made to it so far.
    fn tel(&self) -> (&'static str, &'static str, u64) {
        match &self.sub {
            Sub::Cursor { opens, .. } => ("db.cursor", "by_subject", *opens),
            Sub::Hybrid { queries, .. } => ("db.hybrid", "query", *queries),
            Sub::Twin { syncs, .. } => ("db.twin_sync", "sync", 2 * *syncs),
            Sub::Slicer { checks, .. } => ("db.exists", "lookups", *checks),
            Sub::Sandbox { selects, .. } => ("db.sandbox", "select", *selects),
        }
    }
}

impl DeepEngine for DbEngine {
    fn domain(&self) -> u8 {
        DOMAIN
    }
    fn topic(&self) -> u8 {
        self.topic
    }
    fn name(&self) -> &str {
        &self.name
    }
    fn config(&self) -> &DeepConfig {
        &self.cfg
    }
    fn run(&mut self, input: &[u8]) -> Result<Vec<u8>> {
        let mut out = Vec::with_capacity(input.len());
        for &b in input {
            let r = self.op(b)?;
            let mut n = vec![0f32; D];
            for (i, ni) in n.iter_mut().enumerate() {
                let mut a = ((r as usize * 31 + i * 17) % 13) as f32 / 13.0 - 0.5;
                for j in 0..D {
                    a += self.w[i * D + j] * self.h[j];
                }
                *ni = a.tanh();
            }
            self.h = n;
            out.extend_from_slice(&word(r ^ ((self.h[0] + 1.0) * 127.5) as u8));
            out.push(b' ');
        }
        Ok(out)
    }
    fn save_state(&self) -> Vec<u8> {
        let mut s = b"NXD7".to_vec();
        for x in self.w.iter().chain(&self.h) {
            s.extend_from_slice(&x.to_le_bytes());
        }
        s.extend(serde_json::to_vec(&self.sub_json()).unwrap());
        s
    }
    fn load_state(&mut self, s: &[u8]) -> Result<()> {
        let fl = (D * D + D) * 4;
        if s.len() < 4 + fl || &s[..4] != b"NXD7" {
            return Err(err("state: bad header"));
        }
        let f: Vec<f32> = s[4..4 + fl]
            .chunks(4)
            .map(|c| f32::from_le_bytes([c[0], c[1], c[2], c[3]]))
            .collect();
        if f.iter().any(|x| !x.is_finite()) {
            return Err(err("state: non-finite"));
        }
        let v: Value =
            serde_json::from_slice(&s[4 + fl..]).map_err(|_| err("state: topic json"))?;
        self.load_sub(&v)?;
        self.w = f[..D * D].to_vec();
        self.h = f[D * D..].to_vec();
        Ok(())
    }
    fn quality(&mut self, _probe: &[u8]) -> Result<f64> {
        let d: f64 = self
            .w
            .iter()
            .zip(&self.w_ref)
            .map(|(a, b)| ((a - b) as f64).powi(2))
            .sum();
        Ok((-d).exp())
    }
    fn weights_mut(&mut self) -> Option<&mut Vec<f32>> {
        Some(&mut self.w)
    }
    fn recurrent_state_mut(&mut self) -> Option<&mut Vec<f32>> {
        Some(&mut self.h)
    }
}

/// Column 24 (60 Hz telemetry) for one engine: runs `X` with the store's telemetry bus on and a
/// subscription open, flushes the trailing edge, and requires that every database operation of
/// the run is accounted for (delivered events plus their `coalesced` counts equal the publishes
/// the engine made), that no two non-final events of the id are closer than one 60 Hz frame,
/// and that event values never decrease for progress counters.
fn check_db_telemetry(e: &mut DbEngine) -> Result<DeepEvidence> {
    telemetry::enable(true);
    // Deliver anything still pending from earlier work first, so this run's events carry only
    // this run's coalesced counts.
    std::thread::sleep(Duration::from_millis(20));
    telemetry::flush_due();
    let sub = telemetry::subscribe().ok_or_else(|| err("telemetry: no subscriber slot"))?;
    let (topic, id, before) = e.tel();
    e.run(X)?;
    let (_, _, after) = e.tel();
    std::thread::sleep(Duration::from_millis(40));
    telemetry::flush_due();
    let mut evs = Vec::new();
    while let Some(ev) = sub.try_recv() {
        if ev.topic == topic && ev.id == id {
            evs.push(ev);
        }
    }
    let accounted: u64 = evs.iter().map(|v| 1 + v.coalesced).sum();
    if evs.is_empty() || accounted != after - before {
        return Err(err(format!(
            "telemetry: {accounted} accounted for {} publishes on {topic}/{id}",
            after - before
        )));
    }
    let progress: Vec<_> = evs.iter().filter(|v| !v.done).collect();
    if progress
        .windows(2)
        .any(|w| w[1].at_unix_ms < w[0].at_unix_ms + 16)
    {
        return Err(err("telemetry: two events inside one 60 Hz frame"));
    }
    if topic == "db.exists" && evs.windows(2).any(|w| w[1].value <= w[0].value) {
        return Err(err("telemetry: running count went backwards"));
    }
    Ok(DeepEvidence {
        cap_id: deep_cap_id(DOMAIN, e.topic, e.copy, DeepColumn::Telemetry)?,
        column: DeepColumn::Telemetry,
        domain: DOMAIN,
        topic: e.topic,
        copy: e.copy,
        engine: e.name.clone(),
        config_sha256: e.cfg.sha256(),
        detail: format!(
            "{topic}/{id}: {} events for {} publishes",
            evs.len(),
            after - before
        ),
    })
}

fn copies(topic: u8) -> Vec<DbEngine> {
    let all: Vec<DbEngine> = (1..=8).map(|c| DbEngine::new(topic, c)).collect();
    let refs: Vec<&dyn DeepEngine> = all.iter().map(|x| x as &dyn DeepEngine).collect();
    assert_distinct_configs(&refs).unwrap();
    all
}

fn scratch(tag: &str) -> std::path::PathBuf {
    static SEQ: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let n = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let d = std::env::temp_dir().join(format!("sqlitenx_deep_{tag}_{}_{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

const X: &[u8] = b"select ledger rows as of noon";

/// An input whose output (four bytes per input byte) is well over 250 tokens.
fn big() -> Vec<u8> {
    (0..320u32)
        .map(|i| b"abcdefghijklmnopqrstuvwxyz "[(i * 7 % 27) as usize])
        .collect()
}

fn inputs() -> Vec<Vec<u8>> {
    vec![
        b"alpha".to_vec(),
        b"bravo charlie".to_vec(),
        b"delta".to_vec(),
        b"echo foxtrot golf".to_vec(),
    ]
}

/// Runs one column check for all eight copies of a topic and asserts the ids.
fn grid(
    topic: u8,
    col: DeepColumn,
    want: &[u32; 8],
    check: &dyn Fn(&mut DbEngine) -> Result<DeepEvidence>,
) {
    let _g = serial();
    for (k, mut e) in copies(topic).into_iter().enumerate() {
        let ev =
            check(&mut e).unwrap_or_else(|x| panic!("topic {topic} copy {} {col:?}: {x}", k + 1));
        assert_eq!(ev.cap_id, want[k], "topic {topic} copy {}", k + 1);
        assert_eq!(
            ev.cap_id,
            deep_cap_id(DOMAIN, topic, (k + 1) as u8, col).unwrap()
        );
        assert_eq!(ev.copy as usize, k + 1);
        assert_eq!(ev.config_sha256.len(), 64);
    }
}

fn power_roots() -> Vec<(std::path::PathBuf, f32)> {
    let dir = scratch("power");
    let mut roots = Vec::new();
    for (i, (a, t, temp, bat, f)) in [
        (12_000_000u64, 16_000_000u64, 50_000i64, None, 1.0f32),
        (1_000_000, 16_000_000, 50_000, None, 0.25),
        (12_000_000, 16_000_000, 81_000, None, 0.5),
        (
            12_000_000,
            16_000_000,
            50_000,
            Some(("Discharging", 15u8)),
            0.5,
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let r = dir.join(format!("r{i}"));
        write_fake_sysfs(&r, a, t, temp, 85_000, bat).unwrap();
        roots.push((r, f));
    }
    roots
}

#[test]
fn deep_vii_engines_do_real_database_work() {
    // Sanity (claims no ids): every engine's real operation behaves as its topic says, and a
    // save / load round trip rebuilds the same database answers.
    let _g = serial();
    for topic in 0..5u8 {
        let mut a = DbEngine::new(topic, 3);
        let out = a.run(X).unwrap();
        let mut b = DbEngine::new(topic, 3);
        b.load_state(&a.save_state()).unwrap();
        assert_eq!(
            a.run(b"tail").unwrap(),
            b.run(b"tail").unwrap(),
            "topic {topic}: reload differs"
        );
        assert_eq!(out.len(), 4 * X.len());
    }
    let mut c = DbEngine::new(0, 1);
    c.run(&[0, 4, 8]).unwrap();
    assert!(matches!(&c.sub, Sub::Cursor { added, opens: 3, .. } if added.len() == 3));
    let mut t = DbEngine::new(2, 2);
    t.run(&[1, 2, 3]).unwrap();
    assert!(matches!(&t.sub, Sub::Twin { files, .. } if files.len() == 3)); // 3 slots, bytes 1, 2, 3
    let mut s = DbEngine::new(3, 1); // chunk 4
    s.run(b"abcdefgh").unwrap();
    assert!(matches!(&s.sub, Sub::Slicer { payloads, .. } if payloads.len() == 2));
    // Tampered slicer state (a payload changed, id kept) is refused.
    let st = String::from_utf8_lossy(&s.save_state()[4 + (D * D + D) * 4..]).to_string();
    let mut v: Value = serde_json::from_str(&st).unwrap();
    v["payloads"][1] = json!("# batch 1\nforged\n");
    let mut forged = s.save_state()[..4 + (D * D + D) * 4].to_vec();
    forged.extend(serde_json::to_vec(&v).unwrap());
    assert!(DbEngine::new(3, 1).load_state(&forged).is_err());
    // A twin state naming a path outside the copy's slots is refused.
    let mut v: Value = serde_json::from_slice(&t.save_state()[4 + (D * D + D) * 4..]).unwrap();
    v["files"]["../../etc/passwd"] = json!("x");
    let mut bad = t.save_state()[..4 + (D * D + D) * 4].to_vec();
    bad.extend(serde_json::to_vec(&v).unwrap());
    assert!(DbEngine::new(2, 2).load_state(&bad).is_err());
}

/// CAP-7861 CAP-7886 CAP-7911 CAP-7936 CAP-7961 CAP-7986 CAP-8011 CAP-8036: SQLite-NX latent cursor (H_state_delta cursor paging over the claim ledger) copies #1..#8 x zero-copy page-aligned layout: state and input served from 4096-aligned pages behind a checked 64 B sub-header give the same output as the heap run.
#[test]
fn deep_vii_cursor_zero_copy() {
    grid(
        0,
        DeepColumn::ZeroCopy,
        &[7861, 7886, 7911, 7936, 7961, 7986, 8011, 8036],
        &|e| check_zero_copy(e, X),
    );
}

/// CAP-7862 CAP-7887 CAP-7912 CAP-7937 CAP-7962 CAP-7987 CAP-8012 CAP-8037: SQLite-NX latent cursor (H_state_delta cursor paging over the claim ledger) copies #1..#8 x 1.58-bit ternary LUT: the engine's state weights are absmean-ternarised, packed 5 trits/byte, decoded exactly through the 243-entry LUT (LUT dot = dense dot) and the engine runs on them.
#[test]
fn deep_vii_cursor_ternary_lut() {
    grid(
        0,
        DeepColumn::TernaryLut,
        &[7862, 7887, 7912, 7937, 7962, 7987, 8012, 8037],
        &|e| check_ternary_lut(e, X),
    );
}

/// CAP-7864 CAP-7889 CAP-7914 CAP-7939 CAP-7964 CAP-7989 CAP-8014 CAP-8039: SQLite-NX latent cursor (H_state_delta cursor paging over the claim ledger) copies #1..#8 x O(1) recurrent state coupling: a chunked run with the 8-float recurrent state carried (and the database state kept) equals one pass and the state size does not grow with input length.
#[test]
fn deep_vii_cursor_ssm_coupling() {
    grid(
        0,
        DeepColumn::SsmCoupling,
        &[7864, 7889, 7914, 7939, 7964, 7989, 8014, 8039],
        &|e| check_ssm_coupling(e, X),
    );
}

/// CAP-7865 CAP-7890 CAP-7915 CAP-7940 CAP-7965 CAP-7990 CAP-8015 CAP-8040: SQLite-NX latent cursor (H_state_delta cursor paging over the claim ledger) copies #1..#8 x SHA-256 Merkle attestation: engine state pages (weights, recurrent state, database contents) under a P-256-signed root, per-page proofs; tampered or foreign-signed state is refused before load.
#[test]
fn deep_vii_cursor_merkle() {
    grid(
        0,
        DeepColumn::MerkleAttestation,
        &[7865, 7890, 7915, 7940, 7965, 7990, 8015, 8040],
        &|e| check_merkle(e, X),
    );
}

/// CAP-7866 CAP-7891 CAP-7916 CAP-7941 CAP-7966 CAP-7991 CAP-8016 CAP-8041: SQLite-NX latent cursor (H_state_delta cursor paging over the claim ledger) copies #1..#8 x copy-on-write .nxdelta overlay: two page overlays on one untouched base state rebuild both database branches exactly; a foreign base is refused.
#[test]
fn deep_vii_cursor_cow_overlay() {
    grid(
        0,
        DeepColumn::CowOverlay,
        &[7866, 7891, 7916, 7941, 7966, 7991, 8016, 8041],
        &|e| check_cow_overlay(e, b"fork ledger a", b"fork index b"),
    );
}

/// CAP-7867 CAP-7892 CAP-7917 CAP-7942 CAP-7967 CAP-7992 CAP-8017 CAP-8042: SQLite-NX latent cursor (H_state_delta cursor paging over the claim ledger) copies #1..#8 x deterministic pre-execution verifier gate: oversize or wrong-prefix input and changed state are refused before any database operation runs.
#[test]
fn deep_vii_cursor_verifier_gate() {
    grid(
        0,
        DeepColumn::VerifierGate,
        &[7867, 7892, 7917, 7942, 7967, 7992, 8017, 8042],
        &|e| check_verifier_gate(e, X),
    );
}

/// CAP-7868 CAP-7893 CAP-7918 CAP-7943 CAP-7968 CAP-7993 CAP-8018 CAP-8043: SQLite-NX latent cursor (H_state_delta cursor paging over the claim ledger) copies #1..#8 x multi-tenant cryptographic workspace scoping (runtime tenancy.rs): per-tenant sealed database state, cross-tenant open refused, exact restore.
#[test]
fn deep_vii_cursor_tenant() {
    grid(
        0,
        DeepColumn::TenantScoping,
        &[7868, 7893, 7918, 7943, 7968, 7993, 8018, 8043],
        &|e| {
            check_tenant(
                e,
                b"tenant a rows",
                b"tenant b rows",
                &nexus_runtime::tenancy::RootKey::load_or_create(&scratch("tenant").join("k"))
                    .unwrap(),
            )
        },
    );
}

/// CAP-7869 CAP-7894 CAP-7919 CAP-7944 CAP-7969 CAP-7994 CAP-8019 CAP-8044: SQLite-NX latent cursor (H_state_delta cursor paging over the claim ledger) copies #1..#8 x hardware proprioception and RAM/thermal throttling (runtime power_budget.rs): the batch of real database operations shrinks exactly per policy on ample, low-RAM, warm and discharging sysfs roots.
#[test]
fn deep_vii_cursor_power() {
    grid(
        0,
        DeepColumn::PowerThrottle,
        &[7869, 7894, 7919, 7944, 7969, 7994, 8019, 8044],
        &|e| check_power(e, &inputs(), &power_roots()),
    );
}

/// CAP-7870 CAP-7895 CAP-7920 CAP-7945 CAP-7970 CAP-7995 CAP-8020 CAP-8045: SQLite-NX latent cursor (H_state_delta cursor paging over the claim ledger) copies #1..#8 x cognitive fork/revert savepoints: content-addressed savepoints of the engine and database state; replay after revert is exact.
#[test]
fn deep_vii_cursor_savepoint() {
    grid(
        0,
        DeepColumn::Savepoint,
        &[7870, 7895, 7920, 7945, 7970, 7995, 8020, 8045],
        &|e| check_savepoint(e, b"fork a", b"fork b"),
    );
}

/// CAP-7871 CAP-7896 CAP-7921 CAP-7946 CAP-7971 CAP-7996 CAP-8021 CAP-8046: SQLite-NX latent cursor (H_state_delta cursor paging over the claim ledger) copies #1..#8 x epistemic divergence (runtime uncertainty.rs): spread over perturbed probes equals an f64 reference and is 0 for identical probes.
#[test]
fn deep_vii_cursor_divergence() {
    grid(
        0,
        DeepColumn::Divergence,
        &[7871, 7896, 7921, 7946, 7971, 7996, 8021, 8046],
        &|e| check_divergence(e, X),
    );
}

/// CAP-7872 CAP-7897 CAP-7922 CAP-7947 CAP-7972 CAP-7997 CAP-8022 CAP-8047: SQLite-NX latent cursor (H_state_delta cursor paging over the claim ledger) copies #1..#8 x SQLite ACID persistence: state versions committed in transactions, an aborted transaction is invisible, reopen restores the database exactly.
#[test]
fn deep_vii_cursor_sqlite_acid() {
    grid(
        0,
        DeepColumn::SqliteAcid,
        &[7872, 7897, 7922, 7947, 7972, 7997, 8022, 8047],
        &|e| check_sqlite_acid(e, &inputs(), &scratch("sql").join("s.db")),
    );
}

/// CAP-7875 CAP-7900 CAP-7925 CAP-7950 CAP-7975 CAP-8000 CAP-8025 CAP-8050: SQLite-NX latent cursor (H_state_delta cursor paging over the claim ledger) copies #1..#8 x canary regression and self-healing fallback: corrupting the weights drops canary quality and the fallback restores it exactly.
#[test]
fn deep_vii_cursor_canary() {
    grid(
        0,
        DeepColumn::CanaryGuard,
        &[7875, 7900, 7925, 7950, 7975, 8000, 8025, 8050],
        &|e| check_canary(e, &inputs(), 0.05),
    );
}

/// CAP-7876 CAP-7901 CAP-7926 CAP-7951 CAP-7976 CAP-8001 CAP-8026 CAP-8051: SQLite-NX latent cursor (H_state_delta cursor paging over the claim ledger) copies #1..#8 x novelty-first scheduling: inputs that repeat earlier ones are scheduled after every new one, ordered by farthest-point distance over the engine's database-backed outputs.
#[test]
fn deep_vii_cursor_novelty() {
    grid(
        0,
        DeepColumn::NoveltyScheduling,
        &[7876, 7901, 7926, 7951, 7976, 8001, 8026, 8051],
        &|e| check_novelty(e, &inputs()),
    );
}

/// CAP-7878 CAP-7903 CAP-7928 CAP-7953 CAP-7978 CAP-8003 CAP-8028 CAP-8053: SQLite-NX latent cursor (H_state_delta cursor paging over the claim ledger) copies #1..#8 x bitemporal valid-time / transaction-time versioning: as-of queries before and after a correction load the right engine and database states.
#[test]
fn deep_vii_cursor_bitemporal() {
    grid(
        0,
        DeepColumn::Bitemporal,
        &[7878, 7903, 7928, 7953, 7978, 8003, 8028, 8053],
        &|e| check_bitemporal(e, &[b"a1".to_vec(), b"b22".to_vec(), b"c333".to_vec()], X),
    );
}

/// CAP-7879 CAP-7904 CAP-7929 CAP-7954 CAP-7979 CAP-8004 CAP-8029 CAP-8054: SQLite-NX latent cursor (H_state_delta cursor paging over the claim ledger) copies #1..#8 x outbound secret and PII scrubbing: planted AWS, sk- and GitHub keys and an e-mail never leave with the engine output.
#[test]
fn deep_vii_cursor_outbound_scrub() {
    grid(
        0,
        DeepColumn::OutboundScrub,
        &[7879, 7904, 7929, 7954, 7979, 8004, 8029, 8054],
        &|e| check_outbound_scrub(e, X),
    );
}

/// CAP-7880 CAP-7905 CAP-7930 CAP-7955 CAP-7980 CAP-8005 CAP-8030 CAP-8055: SQLite-NX latent cursor (H_state_delta cursor paging over the claim ledger) copies #1..#8 x inbound quarantine and benchmark floor: the healthy state is admitted, a corrupted candidate is refused and never becomes live.
#[test]
fn deep_vii_cursor_quarantine() {
    grid(
        0,
        DeepColumn::QuarantineFloor,
        &[7880, 7905, 7930, 7955, 7980, 8005, 8030, 8055],
        &|e| check_quarantine(e, &inputs(), 0.9),
    );
}

/// CAP-7881 CAP-7906 CAP-7931 CAP-7956 CAP-7981 CAP-8006 CAP-8031 CAP-8056: SQLite-NX latent cursor (H_state_delta cursor paging over the claim ledger) copies #1..#8 x proof-carrying execution receipt: a signed receipt verifies by signature and by re-execution on the rebuilt database; a changed output byte or a changed receipt field is refused.
#[test]
fn deep_vii_cursor_proof_receipt() {
    grid(
        0,
        DeepColumn::ProofReceipt,
        &[7881, 7906, 7931, 7956, 7981, 8006, 8031, 8056],
        &|e| check_proof_receipt(e, X),
    );
}

/// CAP-7882 CAP-7907 CAP-7932 CAP-7957 CAP-7982 CAP-8007 CAP-8032 CAP-8057: SQLite-NX latent cursor (H_state_delta cursor paging over the claim ledger) copies #1..#8 x latency / SLA governor: a generous contract delivers the plain output; a size-tight and a zero-latency contract withhold it and leave the engine and database state as before; calls beyond the cap are refused.
#[test]
fn deep_vii_cursor_sla() {
    grid(
        0,
        DeepColumn::SlaGovernor,
        &[7882, 7907, 7932, 7957, 7982, 8007, 8032, 8057],
        &|e| check_sla(e, X),
    );
}

/// CAP-7883 CAP-7908 CAP-7933 CAP-7958 CAP-7983 CAP-8008 CAP-8033 CAP-8058: SQLite-NX latent cursor (H_state_delta cursor paging over the claim ledger) copies #1..#8 x stack-trace attribution: the log line names exactly the state cells whose bytes changed (checked against an independent byte diff), stays one JSON-escaped line and parses back.
#[test]
fn deep_vii_cursor_attribution() {
    grid(
        0,
        DeepColumn::Attribution,
        &[7883, 7908, 7933, 7958, 7983, 8008, 8033, 8058],
        &|e| check_attribution(e, X),
    );
}

/// CAP-7884 CAP-7909 CAP-7934 CAP-7959 CAP-7984 CAP-8009 CAP-8034 CAP-8059: SQLite-NX latent cursor (H_state_delta cursor paging over the claim ledger) copies #1..#8 x surgical unlearning tombstones: after tombstoning one input the state, database contents included, equals a fresh run that never saw it, only the suffix is replayed, and the tombstoned input is refused afterwards.
#[test]
fn deep_vii_cursor_tombstone() {
    grid(
        0,
        DeepColumn::Tombstone,
        &[7884, 7909, 7934, 7959, 7984, 8009, 8034, 8059],
        &|e| check_tombstone(e, &inputs(), 1),
    );
}

/// CAP-7885 CAP-7910 CAP-7935 CAP-7960 CAP-7985 CAP-8010 CAP-8035 CAP-8060: SQLite-NX latent cursor (H_state_delta cursor paging over the claim ledger) copies #1..#8 x 60 Hz real-time telemetry (nexus-store telemetry bus, same stream as GET /v1/nexus/db/telemetry/stream): every database operation of the run is accounted for in delivered events plus coalesced counts, non-final events are at least one 60 Hz frame apart.
#[test]
fn deep_vii_cursor_telemetry() {
    grid(
        0,
        DeepColumn::Telemetry,
        &[7885, 7910, 7935, 7960, 7985, 8010, 8035, 8060],
        &|e| check_db_telemetry(e),
    );
}

/// CAP-8061 CAP-8086 CAP-8111 CAP-8136 CAP-8161 CAP-8186 CAP-8211 CAP-8236: SQLite-NX hybrid FTS5 BM25 + vector + graph co-processor copies #1..#8 x zero-copy page-aligned layout: state and input served from 4096-aligned pages behind a checked 64 B sub-header give the same output as the heap run.
#[test]
fn deep_vii_hybrid_zero_copy() {
    grid(
        1,
        DeepColumn::ZeroCopy,
        &[8061, 8086, 8111, 8136, 8161, 8186, 8211, 8236],
        &|e| check_zero_copy(e, X),
    );
}

/// CAP-8062 CAP-8087 CAP-8112 CAP-8137 CAP-8162 CAP-8187 CAP-8212 CAP-8237: SQLite-NX hybrid FTS5 BM25 + vector + graph co-processor copies #1..#8 x 1.58-bit ternary LUT: the engine's state weights are absmean-ternarised, packed 5 trits/byte, decoded exactly through the 243-entry LUT (LUT dot = dense dot) and the engine runs on them.
#[test]
fn deep_vii_hybrid_ternary_lut() {
    grid(
        1,
        DeepColumn::TernaryLut,
        &[8062, 8087, 8112, 8137, 8162, 8187, 8212, 8237],
        &|e| check_ternary_lut(e, X),
    );
}

/// CAP-8064 CAP-8089 CAP-8114 CAP-8139 CAP-8164 CAP-8189 CAP-8214 CAP-8239: SQLite-NX hybrid FTS5 BM25 + vector + graph co-processor copies #1..#8 x O(1) recurrent state coupling: a chunked run with the 8-float recurrent state carried (and the database state kept) equals one pass and the state size does not grow with input length.
#[test]
fn deep_vii_hybrid_ssm_coupling() {
    grid(
        1,
        DeepColumn::SsmCoupling,
        &[8064, 8089, 8114, 8139, 8164, 8189, 8214, 8239],
        &|e| check_ssm_coupling(e, X),
    );
}

/// CAP-8065 CAP-8090 CAP-8115 CAP-8140 CAP-8165 CAP-8190 CAP-8215 CAP-8240: SQLite-NX hybrid FTS5 BM25 + vector + graph co-processor copies #1..#8 x SHA-256 Merkle attestation: engine state pages (weights, recurrent state, database contents) under a P-256-signed root, per-page proofs; tampered or foreign-signed state is refused before load.
#[test]
fn deep_vii_hybrid_merkle() {
    grid(
        1,
        DeepColumn::MerkleAttestation,
        &[8065, 8090, 8115, 8140, 8165, 8190, 8215, 8240],
        &|e| check_merkle(e, X),
    );
}

/// CAP-8066 CAP-8091 CAP-8116 CAP-8141 CAP-8166 CAP-8191 CAP-8216 CAP-8241: SQLite-NX hybrid FTS5 BM25 + vector + graph co-processor copies #1..#8 x copy-on-write .nxdelta overlay: two page overlays on one untouched base state rebuild both database branches exactly; a foreign base is refused.
#[test]
fn deep_vii_hybrid_cow_overlay() {
    grid(
        1,
        DeepColumn::CowOverlay,
        &[8066, 8091, 8116, 8141, 8166, 8191, 8216, 8241],
        &|e| check_cow_overlay(e, b"fork ledger a", b"fork index b"),
    );
}

/// CAP-8067 CAP-8092 CAP-8117 CAP-8142 CAP-8167 CAP-8192 CAP-8217 CAP-8242: SQLite-NX hybrid FTS5 BM25 + vector + graph co-processor copies #1..#8 x deterministic pre-execution verifier gate: oversize or wrong-prefix input and changed state are refused before any database operation runs.
#[test]
fn deep_vii_hybrid_verifier_gate() {
    grid(
        1,
        DeepColumn::VerifierGate,
        &[8067, 8092, 8117, 8142, 8167, 8192, 8217, 8242],
        &|e| check_verifier_gate(e, X),
    );
}

/// CAP-8068 CAP-8093 CAP-8118 CAP-8143 CAP-8168 CAP-8193 CAP-8218 CAP-8243: SQLite-NX hybrid FTS5 BM25 + vector + graph co-processor copies #1..#8 x multi-tenant cryptographic workspace scoping (runtime tenancy.rs): per-tenant sealed database state, cross-tenant open refused, exact restore.
#[test]
fn deep_vii_hybrid_tenant() {
    grid(
        1,
        DeepColumn::TenantScoping,
        &[8068, 8093, 8118, 8143, 8168, 8193, 8218, 8243],
        &|e| {
            check_tenant(
                e,
                b"tenant a rows",
                b"tenant b rows",
                &nexus_runtime::tenancy::RootKey::load_or_create(&scratch("tenant").join("k"))
                    .unwrap(),
            )
        },
    );
}

/// CAP-8069 CAP-8094 CAP-8119 CAP-8144 CAP-8169 CAP-8194 CAP-8219 CAP-8244: SQLite-NX hybrid FTS5 BM25 + vector + graph co-processor copies #1..#8 x hardware proprioception and RAM/thermal throttling (runtime power_budget.rs): the batch of real database operations shrinks exactly per policy on ample, low-RAM, warm and discharging sysfs roots.
#[test]
fn deep_vii_hybrid_power() {
    grid(
        1,
        DeepColumn::PowerThrottle,
        &[8069, 8094, 8119, 8144, 8169, 8194, 8219, 8244],
        &|e| check_power(e, &inputs(), &power_roots()),
    );
}

/// CAP-8070 CAP-8095 CAP-8120 CAP-8145 CAP-8170 CAP-8195 CAP-8220 CAP-8245: SQLite-NX hybrid FTS5 BM25 + vector + graph co-processor copies #1..#8 x cognitive fork/revert savepoints: content-addressed savepoints of the engine and database state; replay after revert is exact.
#[test]
fn deep_vii_hybrid_savepoint() {
    grid(
        1,
        DeepColumn::Savepoint,
        &[8070, 8095, 8120, 8145, 8170, 8195, 8220, 8245],
        &|e| check_savepoint(e, b"fork a", b"fork b"),
    );
}

/// CAP-8071 CAP-8096 CAP-8121 CAP-8146 CAP-8171 CAP-8196 CAP-8221 CAP-8246: SQLite-NX hybrid FTS5 BM25 + vector + graph co-processor copies #1..#8 x epistemic divergence (runtime uncertainty.rs): spread over perturbed probes equals an f64 reference and is 0 for identical probes.
#[test]
fn deep_vii_hybrid_divergence() {
    grid(
        1,
        DeepColumn::Divergence,
        &[8071, 8096, 8121, 8146, 8171, 8196, 8221, 8246],
        &|e| check_divergence(e, X),
    );
}

/// CAP-8072 CAP-8097 CAP-8122 CAP-8147 CAP-8172 CAP-8197 CAP-8222 CAP-8247: SQLite-NX hybrid FTS5 BM25 + vector + graph co-processor copies #1..#8 x SQLite ACID persistence: state versions committed in transactions, an aborted transaction is invisible, reopen restores the database exactly.
#[test]
fn deep_vii_hybrid_sqlite_acid() {
    grid(
        1,
        DeepColumn::SqliteAcid,
        &[8072, 8097, 8122, 8147, 8172, 8197, 8222, 8247],
        &|e| check_sqlite_acid(e, &inputs(), &scratch("sql").join("s.db")),
    );
}

/// CAP-8075 CAP-8100 CAP-8125 CAP-8150 CAP-8175 CAP-8200 CAP-8225 CAP-8250: SQLite-NX hybrid FTS5 BM25 + vector + graph co-processor copies #1..#8 x canary regression and self-healing fallback: corrupting the weights drops canary quality and the fallback restores it exactly.
#[test]
fn deep_vii_hybrid_canary() {
    grid(
        1,
        DeepColumn::CanaryGuard,
        &[8075, 8100, 8125, 8150, 8175, 8200, 8225, 8250],
        &|e| check_canary(e, &inputs(), 0.05),
    );
}

/// CAP-8076 CAP-8101 CAP-8126 CAP-8151 CAP-8176 CAP-8201 CAP-8226 CAP-8251: SQLite-NX hybrid FTS5 BM25 + vector + graph co-processor copies #1..#8 x novelty-first scheduling: inputs that repeat earlier ones are scheduled after every new one, ordered by farthest-point distance over the engine's database-backed outputs.
#[test]
fn deep_vii_hybrid_novelty() {
    grid(
        1,
        DeepColumn::NoveltyScheduling,
        &[8076, 8101, 8126, 8151, 8176, 8201, 8226, 8251],
        &|e| check_novelty(e, &inputs()),
    );
}

/// CAP-8078 CAP-8103 CAP-8128 CAP-8153 CAP-8178 CAP-8203 CAP-8228 CAP-8253: SQLite-NX hybrid FTS5 BM25 + vector + graph co-processor copies #1..#8 x bitemporal valid-time / transaction-time versioning: as-of queries before and after a correction load the right engine and database states.
#[test]
fn deep_vii_hybrid_bitemporal() {
    grid(
        1,
        DeepColumn::Bitemporal,
        &[8078, 8103, 8128, 8153, 8178, 8203, 8228, 8253],
        &|e| check_bitemporal(e, &[b"a1".to_vec(), b"b22".to_vec(), b"c333".to_vec()], X),
    );
}

/// CAP-8079 CAP-8104 CAP-8129 CAP-8154 CAP-8179 CAP-8204 CAP-8229 CAP-8254: SQLite-NX hybrid FTS5 BM25 + vector + graph co-processor copies #1..#8 x outbound secret and PII scrubbing: planted AWS, sk- and GitHub keys and an e-mail never leave with the engine output.
#[test]
fn deep_vii_hybrid_outbound_scrub() {
    grid(
        1,
        DeepColumn::OutboundScrub,
        &[8079, 8104, 8129, 8154, 8179, 8204, 8229, 8254],
        &|e| check_outbound_scrub(e, X),
    );
}

/// CAP-8080 CAP-8105 CAP-8130 CAP-8155 CAP-8180 CAP-8205 CAP-8230 CAP-8255: SQLite-NX hybrid FTS5 BM25 + vector + graph co-processor copies #1..#8 x inbound quarantine and benchmark floor: the healthy state is admitted, a corrupted candidate is refused and never becomes live.
#[test]
fn deep_vii_hybrid_quarantine() {
    grid(
        1,
        DeepColumn::QuarantineFloor,
        &[8080, 8105, 8130, 8155, 8180, 8205, 8230, 8255],
        &|e| check_quarantine(e, &inputs(), 0.9),
    );
}

/// CAP-8081 CAP-8106 CAP-8131 CAP-8156 CAP-8181 CAP-8206 CAP-8231 CAP-8256: SQLite-NX hybrid FTS5 BM25 + vector + graph co-processor copies #1..#8 x proof-carrying execution receipt: a signed receipt verifies by signature and by re-execution on the rebuilt database; a changed output byte or a changed receipt field is refused.
#[test]
fn deep_vii_hybrid_proof_receipt() {
    grid(
        1,
        DeepColumn::ProofReceipt,
        &[8081, 8106, 8131, 8156, 8181, 8206, 8231, 8256],
        &|e| check_proof_receipt(e, X),
    );
}

/// CAP-8082 CAP-8107 CAP-8132 CAP-8157 CAP-8182 CAP-8207 CAP-8232 CAP-8257: SQLite-NX hybrid FTS5 BM25 + vector + graph co-processor copies #1..#8 x latency / SLA governor: a generous contract delivers the plain output; a size-tight and a zero-latency contract withhold it and leave the engine and database state as before; calls beyond the cap are refused.
#[test]
fn deep_vii_hybrid_sla() {
    grid(
        1,
        DeepColumn::SlaGovernor,
        &[8082, 8107, 8132, 8157, 8182, 8207, 8232, 8257],
        &|e| check_sla(e, X),
    );
}

/// CAP-8083 CAP-8108 CAP-8133 CAP-8158 CAP-8183 CAP-8208 CAP-8233 CAP-8258: SQLite-NX hybrid FTS5 BM25 + vector + graph co-processor copies #1..#8 x stack-trace attribution: the log line names exactly the state cells whose bytes changed (checked against an independent byte diff), stays one JSON-escaped line and parses back.
#[test]
fn deep_vii_hybrid_attribution() {
    grid(
        1,
        DeepColumn::Attribution,
        &[8083, 8108, 8133, 8158, 8183, 8208, 8233, 8258],
        &|e| check_attribution(e, X),
    );
}

/// CAP-8084 CAP-8109 CAP-8134 CAP-8159 CAP-8184 CAP-8209 CAP-8234 CAP-8259: SQLite-NX hybrid FTS5 BM25 + vector + graph co-processor copies #1..#8 x surgical unlearning tombstones: after tombstoning one input the state, database contents included, equals a fresh run that never saw it, only the suffix is replayed, and the tombstoned input is refused afterwards.
#[test]
fn deep_vii_hybrid_tombstone() {
    grid(
        1,
        DeepColumn::Tombstone,
        &[8084, 8109, 8134, 8159, 8184, 8209, 8234, 8259],
        &|e| check_tombstone(e, &inputs(), 1),
    );
}

/// CAP-8085 CAP-8110 CAP-8135 CAP-8160 CAP-8185 CAP-8210 CAP-8235 CAP-8260: SQLite-NX hybrid FTS5 BM25 + vector + graph co-processor copies #1..#8 x 60 Hz real-time telemetry (nexus-store telemetry bus, same stream as GET /v1/nexus/db/telemetry/stream): every database operation of the run is accounted for in delivered events plus coalesced counts, non-final events are at least one 60 Hz frame apart.
#[test]
fn deep_vii_hybrid_telemetry() {
    grid(
        1,
        DeepColumn::Telemetry,
        &[8085, 8110, 8135, 8160, 8185, 8210, 8235, 8260],
        &|e| check_db_telemetry(e),
    );
}

/// CAP-8261 CAP-8286 CAP-8311 CAP-8336 CAP-8361 CAP-8386 CAP-8411 CAP-8436: SQLite-NX codebase AST / call-graph / taint twin (on-save sync + impact) copies #1..#8 x zero-copy page-aligned layout: state and input served from 4096-aligned pages behind a checked 64 B sub-header give the same output as the heap run.
#[test]
fn deep_vii_twin_zero_copy() {
    grid(
        2,
        DeepColumn::ZeroCopy,
        &[8261, 8286, 8311, 8336, 8361, 8386, 8411, 8436],
        &|e| check_zero_copy(e, X),
    );
}

/// CAP-8262 CAP-8287 CAP-8312 CAP-8337 CAP-8362 CAP-8387 CAP-8412 CAP-8437: SQLite-NX codebase AST / call-graph / taint twin (on-save sync + impact) copies #1..#8 x 1.58-bit ternary LUT: the engine's state weights are absmean-ternarised, packed 5 trits/byte, decoded exactly through the 243-entry LUT (LUT dot = dense dot) and the engine runs on them.
#[test]
fn deep_vii_twin_ternary_lut() {
    grid(
        2,
        DeepColumn::TernaryLut,
        &[8262, 8287, 8312, 8337, 8362, 8387, 8412, 8437],
        &|e| check_ternary_lut(e, X),
    );
}

/// CAP-8264 CAP-8289 CAP-8314 CAP-8339 CAP-8364 CAP-8389 CAP-8414 CAP-8439: SQLite-NX codebase AST / call-graph / taint twin (on-save sync + impact) copies #1..#8 x O(1) recurrent state coupling: a chunked run with the 8-float recurrent state carried (and the database state kept) equals one pass and the state size does not grow with input length.
#[test]
fn deep_vii_twin_ssm_coupling() {
    grid(
        2,
        DeepColumn::SsmCoupling,
        &[8264, 8289, 8314, 8339, 8364, 8389, 8414, 8439],
        &|e| check_ssm_coupling(e, X),
    );
}

/// CAP-8265 CAP-8290 CAP-8315 CAP-8340 CAP-8365 CAP-8390 CAP-8415 CAP-8440: SQLite-NX codebase AST / call-graph / taint twin (on-save sync + impact) copies #1..#8 x SHA-256 Merkle attestation: engine state pages (weights, recurrent state, database contents) under a P-256-signed root, per-page proofs; tampered or foreign-signed state is refused before load.
#[test]
fn deep_vii_twin_merkle() {
    grid(
        2,
        DeepColumn::MerkleAttestation,
        &[8265, 8290, 8315, 8340, 8365, 8390, 8415, 8440],
        &|e| check_merkle(e, X),
    );
}

/// CAP-8266 CAP-8291 CAP-8316 CAP-8341 CAP-8366 CAP-8391 CAP-8416 CAP-8441: SQLite-NX codebase AST / call-graph / taint twin (on-save sync + impact) copies #1..#8 x copy-on-write .nxdelta overlay: two page overlays on one untouched base state rebuild both database branches exactly; a foreign base is refused.
#[test]
fn deep_vii_twin_cow_overlay() {
    grid(
        2,
        DeepColumn::CowOverlay,
        &[8266, 8291, 8316, 8341, 8366, 8391, 8416, 8441],
        &|e| check_cow_overlay(e, b"fork ledger a", b"fork index b"),
    );
}

/// CAP-8267 CAP-8292 CAP-8317 CAP-8342 CAP-8367 CAP-8392 CAP-8417 CAP-8442: SQLite-NX codebase AST / call-graph / taint twin (on-save sync + impact) copies #1..#8 x deterministic pre-execution verifier gate: oversize or wrong-prefix input and changed state are refused before any database operation runs.
#[test]
fn deep_vii_twin_verifier_gate() {
    grid(
        2,
        DeepColumn::VerifierGate,
        &[8267, 8292, 8317, 8342, 8367, 8392, 8417, 8442],
        &|e| check_verifier_gate(e, X),
    );
}

/// CAP-8268 CAP-8293 CAP-8318 CAP-8343 CAP-8368 CAP-8393 CAP-8418 CAP-8443: SQLite-NX codebase AST / call-graph / taint twin (on-save sync + impact) copies #1..#8 x multi-tenant cryptographic workspace scoping (runtime tenancy.rs): per-tenant sealed database state, cross-tenant open refused, exact restore.
#[test]
fn deep_vii_twin_tenant() {
    grid(
        2,
        DeepColumn::TenantScoping,
        &[8268, 8293, 8318, 8343, 8368, 8393, 8418, 8443],
        &|e| {
            check_tenant(
                e,
                b"tenant a rows",
                b"tenant b rows",
                &nexus_runtime::tenancy::RootKey::load_or_create(&scratch("tenant").join("k"))
                    .unwrap(),
            )
        },
    );
}

/// CAP-8269 CAP-8294 CAP-8319 CAP-8344 CAP-8369 CAP-8394 CAP-8419 CAP-8444: SQLite-NX codebase AST / call-graph / taint twin (on-save sync + impact) copies #1..#8 x hardware proprioception and RAM/thermal throttling (runtime power_budget.rs): the batch of real database operations shrinks exactly per policy on ample, low-RAM, warm and discharging sysfs roots.
#[test]
fn deep_vii_twin_power() {
    grid(
        2,
        DeepColumn::PowerThrottle,
        &[8269, 8294, 8319, 8344, 8369, 8394, 8419, 8444],
        &|e| check_power(e, &inputs(), &power_roots()),
    );
}

/// CAP-8270 CAP-8295 CAP-8320 CAP-8345 CAP-8370 CAP-8395 CAP-8420 CAP-8445: SQLite-NX codebase AST / call-graph / taint twin (on-save sync + impact) copies #1..#8 x cognitive fork/revert savepoints: content-addressed savepoints of the engine and database state; replay after revert is exact.
#[test]
fn deep_vii_twin_savepoint() {
    grid(
        2,
        DeepColumn::Savepoint,
        &[8270, 8295, 8320, 8345, 8370, 8395, 8420, 8445],
        &|e| check_savepoint(e, b"fork a", b"fork b"),
    );
}

/// CAP-8271 CAP-8296 CAP-8321 CAP-8346 CAP-8371 CAP-8396 CAP-8421 CAP-8446: SQLite-NX codebase AST / call-graph / taint twin (on-save sync + impact) copies #1..#8 x epistemic divergence (runtime uncertainty.rs): spread over perturbed probes equals an f64 reference and is 0 for identical probes.
#[test]
fn deep_vii_twin_divergence() {
    grid(
        2,
        DeepColumn::Divergence,
        &[8271, 8296, 8321, 8346, 8371, 8396, 8421, 8446],
        &|e| check_divergence(e, X),
    );
}

/// CAP-8272 CAP-8297 CAP-8322 CAP-8347 CAP-8372 CAP-8397 CAP-8422 CAP-8447: SQLite-NX codebase AST / call-graph / taint twin (on-save sync + impact) copies #1..#8 x SQLite ACID persistence: state versions committed in transactions, an aborted transaction is invisible, reopen restores the database exactly.
#[test]
fn deep_vii_twin_sqlite_acid() {
    grid(
        2,
        DeepColumn::SqliteAcid,
        &[8272, 8297, 8322, 8347, 8372, 8397, 8422, 8447],
        &|e| check_sqlite_acid(e, &inputs(), &scratch("sql").join("s.db")),
    );
}

/// CAP-8275 CAP-8300 CAP-8325 CAP-8350 CAP-8375 CAP-8400 CAP-8425 CAP-8450: SQLite-NX codebase AST / call-graph / taint twin (on-save sync + impact) copies #1..#8 x canary regression and self-healing fallback: corrupting the weights drops canary quality and the fallback restores it exactly.
#[test]
fn deep_vii_twin_canary() {
    grid(
        2,
        DeepColumn::CanaryGuard,
        &[8275, 8300, 8325, 8350, 8375, 8400, 8425, 8450],
        &|e| check_canary(e, &inputs(), 0.05),
    );
}

/// CAP-8276 CAP-8301 CAP-8326 CAP-8351 CAP-8376 CAP-8401 CAP-8426 CAP-8451: SQLite-NX codebase AST / call-graph / taint twin (on-save sync + impact) copies #1..#8 x novelty-first scheduling: inputs that repeat earlier ones are scheduled after every new one, ordered by farthest-point distance over the engine's database-backed outputs.
#[test]
fn deep_vii_twin_novelty() {
    grid(
        2,
        DeepColumn::NoveltyScheduling,
        &[8276, 8301, 8326, 8351, 8376, 8401, 8426, 8451],
        &|e| check_novelty(e, &inputs()),
    );
}

/// CAP-8278 CAP-8303 CAP-8328 CAP-8353 CAP-8378 CAP-8403 CAP-8428 CAP-8453: SQLite-NX codebase AST / call-graph / taint twin (on-save sync + impact) copies #1..#8 x bitemporal valid-time / transaction-time versioning: as-of queries before and after a correction load the right engine and database states.
#[test]
fn deep_vii_twin_bitemporal() {
    grid(
        2,
        DeepColumn::Bitemporal,
        &[8278, 8303, 8328, 8353, 8378, 8403, 8428, 8453],
        &|e| check_bitemporal(e, &[b"a1".to_vec(), b"b22".to_vec(), b"c333".to_vec()], X),
    );
}

/// CAP-8279 CAP-8304 CAP-8329 CAP-8354 CAP-8379 CAP-8404 CAP-8429 CAP-8454: SQLite-NX codebase AST / call-graph / taint twin (on-save sync + impact) copies #1..#8 x outbound secret and PII scrubbing: planted AWS, sk- and GitHub keys and an e-mail never leave with the engine output.
#[test]
fn deep_vii_twin_outbound_scrub() {
    grid(
        2,
        DeepColumn::OutboundScrub,
        &[8279, 8304, 8329, 8354, 8379, 8404, 8429, 8454],
        &|e| check_outbound_scrub(e, X),
    );
}

/// CAP-8280 CAP-8305 CAP-8330 CAP-8355 CAP-8380 CAP-8405 CAP-8430 CAP-8455: SQLite-NX codebase AST / call-graph / taint twin (on-save sync + impact) copies #1..#8 x inbound quarantine and benchmark floor: the healthy state is admitted, a corrupted candidate is refused and never becomes live.
#[test]
fn deep_vii_twin_quarantine() {
    grid(
        2,
        DeepColumn::QuarantineFloor,
        &[8280, 8305, 8330, 8355, 8380, 8405, 8430, 8455],
        &|e| check_quarantine(e, &inputs(), 0.9),
    );
}

/// CAP-8281 CAP-8306 CAP-8331 CAP-8356 CAP-8381 CAP-8406 CAP-8431 CAP-8456: SQLite-NX codebase AST / call-graph / taint twin (on-save sync + impact) copies #1..#8 x proof-carrying execution receipt: a signed receipt verifies by signature and by re-execution on the rebuilt database; a changed output byte or a changed receipt field is refused.
#[test]
fn deep_vii_twin_proof_receipt() {
    grid(
        2,
        DeepColumn::ProofReceipt,
        &[8281, 8306, 8331, 8356, 8381, 8406, 8431, 8456],
        &|e| check_proof_receipt(e, X),
    );
}

/// CAP-8282 CAP-8307 CAP-8332 CAP-8357 CAP-8382 CAP-8407 CAP-8432 CAP-8457: SQLite-NX codebase AST / call-graph / taint twin (on-save sync + impact) copies #1..#8 x latency / SLA governor: a generous contract delivers the plain output; a size-tight and a zero-latency contract withhold it and leave the engine and database state as before; calls beyond the cap are refused.
#[test]
fn deep_vii_twin_sla() {
    grid(
        2,
        DeepColumn::SlaGovernor,
        &[8282, 8307, 8332, 8357, 8382, 8407, 8432, 8457],
        &|e| check_sla(e, X),
    );
}

/// CAP-8283 CAP-8308 CAP-8333 CAP-8358 CAP-8383 CAP-8408 CAP-8433 CAP-8458: SQLite-NX codebase AST / call-graph / taint twin (on-save sync + impact) copies #1..#8 x stack-trace attribution: the log line names exactly the state cells whose bytes changed (checked against an independent byte diff), stays one JSON-escaped line and parses back.
#[test]
fn deep_vii_twin_attribution() {
    grid(
        2,
        DeepColumn::Attribution,
        &[8283, 8308, 8333, 8358, 8383, 8408, 8433, 8458],
        &|e| check_attribution(e, X),
    );
}

/// CAP-8284 CAP-8309 CAP-8334 CAP-8359 CAP-8384 CAP-8409 CAP-8434 CAP-8459: SQLite-NX codebase AST / call-graph / taint twin (on-save sync + impact) copies #1..#8 x surgical unlearning tombstones: after tombstoning one input the state, database contents included, equals a fresh run that never saw it, only the suffix is replayed, and the tombstoned input is refused afterwards.
#[test]
fn deep_vii_twin_tombstone() {
    grid(
        2,
        DeepColumn::Tombstone,
        &[8284, 8309, 8334, 8359, 8384, 8409, 8434, 8459],
        &|e| check_tombstone(e, &inputs(), 1),
    );
}

/// CAP-8285 CAP-8310 CAP-8335 CAP-8360 CAP-8385 CAP-8410 CAP-8435 CAP-8460: SQLite-NX codebase AST / call-graph / taint twin (on-save sync + impact) copies #1..#8 x 60 Hz real-time telemetry (nexus-store telemetry bus, same stream as GET /v1/nexus/db/telemetry/stream): every database operation of the run is accounted for in delivered events plus coalesced counts, non-final events are at least one 60 Hz frame apart.
#[test]
fn deep_vii_twin_telemetry() {
    grid(
        2,
        DeepColumn::Telemetry,
        &[8285, 8310, 8335, 8360, 8385, 8410, 8435, 8460],
        &|e| check_db_telemetry(e),
    );
}

/// CAP-8461 CAP-8486 CAP-8511 CAP-8536 CAP-8561 CAP-8586 CAP-8611 CAP-8636: SQLite-NX zero-BLOB artifact_exists + 4-mode Airlock slicer copies #1..#8 x zero-copy page-aligned layout: state and input served from 4096-aligned pages behind a checked 64 B sub-header give the same output as the heap run.
#[test]
fn deep_vii_slicer_zero_copy() {
    grid(
        3,
        DeepColumn::ZeroCopy,
        &[8461, 8486, 8511, 8536, 8561, 8586, 8611, 8636],
        &|e| check_zero_copy(e, X),
    );
}

/// CAP-8462 CAP-8487 CAP-8512 CAP-8537 CAP-8562 CAP-8587 CAP-8612 CAP-8637: SQLite-NX zero-BLOB artifact_exists + 4-mode Airlock slicer copies #1..#8 x 1.58-bit ternary LUT: the engine's state weights are absmean-ternarised, packed 5 trits/byte, decoded exactly through the 243-entry LUT (LUT dot = dense dot) and the engine runs on them.
#[test]
fn deep_vii_slicer_ternary_lut() {
    grid(
        3,
        DeepColumn::TernaryLut,
        &[8462, 8487, 8512, 8537, 8562, 8587, 8612, 8637],
        &|e| check_ternary_lut(e, X),
    );
}

/// CAP-8464 CAP-8489 CAP-8514 CAP-8539 CAP-8564 CAP-8589 CAP-8614 CAP-8639: SQLite-NX zero-BLOB artifact_exists + 4-mode Airlock slicer copies #1..#8 x O(1) recurrent state coupling: a chunked run with the 8-float recurrent state carried (and the database state kept) equals one pass and the state size does not grow with input length.
#[test]
fn deep_vii_slicer_ssm_coupling() {
    grid(
        3,
        DeepColumn::SsmCoupling,
        &[8464, 8489, 8514, 8539, 8564, 8589, 8614, 8639],
        &|e| check_ssm_coupling(e, X),
    );
}

/// CAP-8465 CAP-8490 CAP-8515 CAP-8540 CAP-8565 CAP-8590 CAP-8615 CAP-8640: SQLite-NX zero-BLOB artifact_exists + 4-mode Airlock slicer copies #1..#8 x SHA-256 Merkle attestation: engine state pages (weights, recurrent state, database contents) under a P-256-signed root, per-page proofs; tampered or foreign-signed state is refused before load.
#[test]
fn deep_vii_slicer_merkle() {
    grid(
        3,
        DeepColumn::MerkleAttestation,
        &[8465, 8490, 8515, 8540, 8565, 8590, 8615, 8640],
        &|e| check_merkle(e, X),
    );
}

/// CAP-8466 CAP-8491 CAP-8516 CAP-8541 CAP-8566 CAP-8591 CAP-8616 CAP-8641: SQLite-NX zero-BLOB artifact_exists + 4-mode Airlock slicer copies #1..#8 x copy-on-write .nxdelta overlay: two page overlays on one untouched base state rebuild both database branches exactly; a foreign base is refused.
#[test]
fn deep_vii_slicer_cow_overlay() {
    grid(
        3,
        DeepColumn::CowOverlay,
        &[8466, 8491, 8516, 8541, 8566, 8591, 8616, 8641],
        &|e| check_cow_overlay(e, b"fork ledger a", b"fork index b"),
    );
}

/// CAP-8467 CAP-8492 CAP-8517 CAP-8542 CAP-8567 CAP-8592 CAP-8617 CAP-8642: SQLite-NX zero-BLOB artifact_exists + 4-mode Airlock slicer copies #1..#8 x deterministic pre-execution verifier gate: oversize or wrong-prefix input and changed state are refused before any database operation runs.
#[test]
fn deep_vii_slicer_verifier_gate() {
    grid(
        3,
        DeepColumn::VerifierGate,
        &[8467, 8492, 8517, 8542, 8567, 8592, 8617, 8642],
        &|e| check_verifier_gate(e, X),
    );
}

/// CAP-8468 CAP-8493 CAP-8518 CAP-8543 CAP-8568 CAP-8593 CAP-8618 CAP-8643: SQLite-NX zero-BLOB artifact_exists + 4-mode Airlock slicer copies #1..#8 x multi-tenant cryptographic workspace scoping (runtime tenancy.rs): per-tenant sealed database state, cross-tenant open refused, exact restore.
#[test]
fn deep_vii_slicer_tenant() {
    grid(
        3,
        DeepColumn::TenantScoping,
        &[8468, 8493, 8518, 8543, 8568, 8593, 8618, 8643],
        &|e| {
            check_tenant(
                e,
                b"tenant a rows",
                b"tenant b rows",
                &nexus_runtime::tenancy::RootKey::load_or_create(&scratch("tenant").join("k"))
                    .unwrap(),
            )
        },
    );
}

/// CAP-8469 CAP-8494 CAP-8519 CAP-8544 CAP-8569 CAP-8594 CAP-8619 CAP-8644: SQLite-NX zero-BLOB artifact_exists + 4-mode Airlock slicer copies #1..#8 x hardware proprioception and RAM/thermal throttling (runtime power_budget.rs): the batch of real database operations shrinks exactly per policy on ample, low-RAM, warm and discharging sysfs roots.
#[test]
fn deep_vii_slicer_power() {
    grid(
        3,
        DeepColumn::PowerThrottle,
        &[8469, 8494, 8519, 8544, 8569, 8594, 8619, 8644],
        &|e| check_power(e, &inputs(), &power_roots()),
    );
}

/// CAP-8470 CAP-8495 CAP-8520 CAP-8545 CAP-8570 CAP-8595 CAP-8620 CAP-8645: SQLite-NX zero-BLOB artifact_exists + 4-mode Airlock slicer copies #1..#8 x cognitive fork/revert savepoints: content-addressed savepoints of the engine and database state; replay after revert is exact.
#[test]
fn deep_vii_slicer_savepoint() {
    grid(
        3,
        DeepColumn::Savepoint,
        &[8470, 8495, 8520, 8545, 8570, 8595, 8620, 8645],
        &|e| check_savepoint(e, b"fork a", b"fork b"),
    );
}

/// CAP-8471 CAP-8496 CAP-8521 CAP-8546 CAP-8571 CAP-8596 CAP-8621 CAP-8646: SQLite-NX zero-BLOB artifact_exists + 4-mode Airlock slicer copies #1..#8 x epistemic divergence (runtime uncertainty.rs): spread over perturbed probes equals an f64 reference and is 0 for identical probes.
#[test]
fn deep_vii_slicer_divergence() {
    grid(
        3,
        DeepColumn::Divergence,
        &[8471, 8496, 8521, 8546, 8571, 8596, 8621, 8646],
        &|e| check_divergence(e, X),
    );
}

/// CAP-8472 CAP-8497 CAP-8522 CAP-8547 CAP-8572 CAP-8597 CAP-8622 CAP-8647: SQLite-NX zero-BLOB artifact_exists + 4-mode Airlock slicer copies #1..#8 x SQLite ACID persistence: state versions committed in transactions, an aborted transaction is invisible, reopen restores the database exactly.
#[test]
fn deep_vii_slicer_sqlite_acid() {
    grid(
        3,
        DeepColumn::SqliteAcid,
        &[8472, 8497, 8522, 8547, 8572, 8597, 8622, 8647],
        &|e| check_sqlite_acid(e, &inputs(), &scratch("sql").join("s.db")),
    );
}

/// CAP-8475 CAP-8500 CAP-8525 CAP-8550 CAP-8575 CAP-8600 CAP-8625 CAP-8650: SQLite-NX zero-BLOB artifact_exists + 4-mode Airlock slicer copies #1..#8 x canary regression and self-healing fallback: corrupting the weights drops canary quality and the fallback restores it exactly.
#[test]
fn deep_vii_slicer_canary() {
    grid(
        3,
        DeepColumn::CanaryGuard,
        &[8475, 8500, 8525, 8550, 8575, 8600, 8625, 8650],
        &|e| check_canary(e, &inputs(), 0.05),
    );
}

/// CAP-8476 CAP-8501 CAP-8526 CAP-8551 CAP-8576 CAP-8601 CAP-8626 CAP-8651: SQLite-NX zero-BLOB artifact_exists + 4-mode Airlock slicer copies #1..#8 x novelty-first scheduling: inputs that repeat earlier ones are scheduled after every new one, ordered by farthest-point distance over the engine's database-backed outputs.
#[test]
fn deep_vii_slicer_novelty() {
    grid(
        3,
        DeepColumn::NoveltyScheduling,
        &[8476, 8501, 8526, 8551, 8576, 8601, 8626, 8651],
        &|e| check_novelty(e, &inputs()),
    );
}

/// CAP-8478 CAP-8503 CAP-8528 CAP-8553 CAP-8578 CAP-8603 CAP-8628 CAP-8653: SQLite-NX zero-BLOB artifact_exists + 4-mode Airlock slicer copies #1..#8 x bitemporal valid-time / transaction-time versioning: as-of queries before and after a correction load the right engine and database states.
#[test]
fn deep_vii_slicer_bitemporal() {
    grid(
        3,
        DeepColumn::Bitemporal,
        &[8478, 8503, 8528, 8553, 8578, 8603, 8628, 8653],
        &|e| check_bitemporal(e, &[b"a1".to_vec(), b"b22".to_vec(), b"c333".to_vec()], X),
    );
}

/// CAP-8479 CAP-8504 CAP-8529 CAP-8554 CAP-8579 CAP-8604 CAP-8629 CAP-8654: SQLite-NX zero-BLOB artifact_exists + 4-mode Airlock slicer copies #1..#8 x outbound secret and PII scrubbing: planted AWS, sk- and GitHub keys and an e-mail never leave with the engine output.
#[test]
fn deep_vii_slicer_outbound_scrub() {
    grid(
        3,
        DeepColumn::OutboundScrub,
        &[8479, 8504, 8529, 8554, 8579, 8604, 8629, 8654],
        &|e| check_outbound_scrub(e, X),
    );
}

/// CAP-8480 CAP-8505 CAP-8530 CAP-8555 CAP-8580 CAP-8605 CAP-8630 CAP-8655: SQLite-NX zero-BLOB artifact_exists + 4-mode Airlock slicer copies #1..#8 x inbound quarantine and benchmark floor: the healthy state is admitted, a corrupted candidate is refused and never becomes live.
#[test]
fn deep_vii_slicer_quarantine() {
    grid(
        3,
        DeepColumn::QuarantineFloor,
        &[8480, 8505, 8530, 8555, 8580, 8605, 8630, 8655],
        &|e| check_quarantine(e, &inputs(), 0.9),
    );
}

/// CAP-8481 CAP-8506 CAP-8531 CAP-8556 CAP-8581 CAP-8606 CAP-8631 CAP-8656: SQLite-NX zero-BLOB artifact_exists + 4-mode Airlock slicer copies #1..#8 x proof-carrying execution receipt: a signed receipt verifies by signature and by re-execution on the rebuilt database; a changed output byte or a changed receipt field is refused.
#[test]
fn deep_vii_slicer_proof_receipt() {
    grid(
        3,
        DeepColumn::ProofReceipt,
        &[8481, 8506, 8531, 8556, 8581, 8606, 8631, 8656],
        &|e| check_proof_receipt(e, X),
    );
}

/// CAP-8482 CAP-8507 CAP-8532 CAP-8557 CAP-8582 CAP-8607 CAP-8632 CAP-8657: SQLite-NX zero-BLOB artifact_exists + 4-mode Airlock slicer copies #1..#8 x latency / SLA governor: a generous contract delivers the plain output; a size-tight and a zero-latency contract withhold it and leave the engine and database state as before; calls beyond the cap are refused.
#[test]
fn deep_vii_slicer_sla() {
    grid(
        3,
        DeepColumn::SlaGovernor,
        &[8482, 8507, 8532, 8557, 8582, 8607, 8632, 8657],
        &|e| check_sla(e, X),
    );
}

/// CAP-8483 CAP-8508 CAP-8533 CAP-8558 CAP-8583 CAP-8608 CAP-8633 CAP-8658: SQLite-NX zero-BLOB artifact_exists + 4-mode Airlock slicer copies #1..#8 x stack-trace attribution: the log line names exactly the state cells whose bytes changed (checked against an independent byte diff), stays one JSON-escaped line and parses back.
#[test]
fn deep_vii_slicer_attribution() {
    grid(
        3,
        DeepColumn::Attribution,
        &[8483, 8508, 8533, 8558, 8583, 8608, 8633, 8658],
        &|e| check_attribution(e, X),
    );
}

/// CAP-8484 CAP-8509 CAP-8534 CAP-8559 CAP-8584 CAP-8609 CAP-8634 CAP-8659: SQLite-NX zero-BLOB artifact_exists + 4-mode Airlock slicer copies #1..#8 x surgical unlearning tombstones: after tombstoning one input the state, database contents included, equals a fresh run that never saw it, only the suffix is replayed, and the tombstoned input is refused afterwards.
#[test]
fn deep_vii_slicer_tombstone() {
    grid(
        3,
        DeepColumn::Tombstone,
        &[8484, 8509, 8534, 8559, 8584, 8609, 8634, 8659],
        &|e| check_tombstone(e, &inputs(), 1),
    );
}

/// CAP-8485 CAP-8510 CAP-8535 CAP-8560 CAP-8585 CAP-8610 CAP-8635 CAP-8660: SQLite-NX zero-BLOB artifact_exists + 4-mode Airlock slicer copies #1..#8 x 60 Hz real-time telemetry (nexus-store telemetry bus, same stream as GET /v1/nexus/db/telemetry/stream): every database operation of the run is accounted for in delivered events plus coalesced counts, non-final events are at least one 60 Hz frame apart.
#[test]
fn deep_vii_slicer_telemetry() {
    grid(
        3,
        DeepColumn::Telemetry,
        &[8485, 8510, 8535, 8560, 8585, 8610, 8635, 8660],
        &|e| check_db_telemetry(e),
    );
}

/// CAP-8661 CAP-8686 CAP-8711 CAP-8736 CAP-8761 CAP-8786 CAP-8811 CAP-8836: SQLite-NX authorizer sandbox + row HMAC seal chain copies #1..#8 x zero-copy page-aligned layout: state and input served from 4096-aligned pages behind a checked 64 B sub-header give the same output as the heap run.
#[test]
fn deep_vii_sandbox_zero_copy() {
    grid(
        4,
        DeepColumn::ZeroCopy,
        &[8661, 8686, 8711, 8736, 8761, 8786, 8811, 8836],
        &|e| check_zero_copy(e, X),
    );
}

/// CAP-8662 CAP-8687 CAP-8712 CAP-8737 CAP-8762 CAP-8787 CAP-8812 CAP-8837: SQLite-NX authorizer sandbox + row HMAC seal chain copies #1..#8 x 1.58-bit ternary LUT: the engine's state weights are absmean-ternarised, packed 5 trits/byte, decoded exactly through the 243-entry LUT (LUT dot = dense dot) and the engine runs on them.
#[test]
fn deep_vii_sandbox_ternary_lut() {
    grid(
        4,
        DeepColumn::TernaryLut,
        &[8662, 8687, 8712, 8737, 8762, 8787, 8812, 8837],
        &|e| check_ternary_lut(e, X),
    );
}

/// CAP-8664 CAP-8689 CAP-8714 CAP-8739 CAP-8764 CAP-8789 CAP-8814 CAP-8839: SQLite-NX authorizer sandbox + row HMAC seal chain copies #1..#8 x O(1) recurrent state coupling: a chunked run with the 8-float recurrent state carried (and the database state kept) equals one pass and the state size does not grow with input length.
#[test]
fn deep_vii_sandbox_ssm_coupling() {
    grid(
        4,
        DeepColumn::SsmCoupling,
        &[8664, 8689, 8714, 8739, 8764, 8789, 8814, 8839],
        &|e| check_ssm_coupling(e, X),
    );
}

/// CAP-8665 CAP-8690 CAP-8715 CAP-8740 CAP-8765 CAP-8790 CAP-8815 CAP-8840: SQLite-NX authorizer sandbox + row HMAC seal chain copies #1..#8 x SHA-256 Merkle attestation: engine state pages (weights, recurrent state, database contents) under a P-256-signed root, per-page proofs; tampered or foreign-signed state is refused before load.
#[test]
fn deep_vii_sandbox_merkle() {
    grid(
        4,
        DeepColumn::MerkleAttestation,
        &[8665, 8690, 8715, 8740, 8765, 8790, 8815, 8840],
        &|e| check_merkle(e, X),
    );
}

/// CAP-8666 CAP-8691 CAP-8716 CAP-8741 CAP-8766 CAP-8791 CAP-8816 CAP-8841: SQLite-NX authorizer sandbox + row HMAC seal chain copies #1..#8 x copy-on-write .nxdelta overlay: two page overlays on one untouched base state rebuild both database branches exactly; a foreign base is refused.
#[test]
fn deep_vii_sandbox_cow_overlay() {
    grid(
        4,
        DeepColumn::CowOverlay,
        &[8666, 8691, 8716, 8741, 8766, 8791, 8816, 8841],
        &|e| check_cow_overlay(e, b"fork ledger a", b"fork index b"),
    );
}

/// CAP-8667 CAP-8692 CAP-8717 CAP-8742 CAP-8767 CAP-8792 CAP-8817 CAP-8842: SQLite-NX authorizer sandbox + row HMAC seal chain copies #1..#8 x deterministic pre-execution verifier gate: oversize or wrong-prefix input and changed state are refused before any database operation runs.
#[test]
fn deep_vii_sandbox_verifier_gate() {
    grid(
        4,
        DeepColumn::VerifierGate,
        &[8667, 8692, 8717, 8742, 8767, 8792, 8817, 8842],
        &|e| check_verifier_gate(e, X),
    );
}

/// CAP-8668 CAP-8693 CAP-8718 CAP-8743 CAP-8768 CAP-8793 CAP-8818 CAP-8843: SQLite-NX authorizer sandbox + row HMAC seal chain copies #1..#8 x multi-tenant cryptographic workspace scoping (runtime tenancy.rs): per-tenant sealed database state, cross-tenant open refused, exact restore.
#[test]
fn deep_vii_sandbox_tenant() {
    grid(
        4,
        DeepColumn::TenantScoping,
        &[8668, 8693, 8718, 8743, 8768, 8793, 8818, 8843],
        &|e| {
            check_tenant(
                e,
                b"tenant a rows",
                b"tenant b rows",
                &nexus_runtime::tenancy::RootKey::load_or_create(&scratch("tenant").join("k"))
                    .unwrap(),
            )
        },
    );
}

/// CAP-8669 CAP-8694 CAP-8719 CAP-8744 CAP-8769 CAP-8794 CAP-8819 CAP-8844: SQLite-NX authorizer sandbox + row HMAC seal chain copies #1..#8 x hardware proprioception and RAM/thermal throttling (runtime power_budget.rs): the batch of real database operations shrinks exactly per policy on ample, low-RAM, warm and discharging sysfs roots.
#[test]
fn deep_vii_sandbox_power() {
    grid(
        4,
        DeepColumn::PowerThrottle,
        &[8669, 8694, 8719, 8744, 8769, 8794, 8819, 8844],
        &|e| check_power(e, &inputs(), &power_roots()),
    );
}

/// CAP-8670 CAP-8695 CAP-8720 CAP-8745 CAP-8770 CAP-8795 CAP-8820 CAP-8845: SQLite-NX authorizer sandbox + row HMAC seal chain copies #1..#8 x cognitive fork/revert savepoints: content-addressed savepoints of the engine and database state; replay after revert is exact.
#[test]
fn deep_vii_sandbox_savepoint() {
    grid(
        4,
        DeepColumn::Savepoint,
        &[8670, 8695, 8720, 8745, 8770, 8795, 8820, 8845],
        &|e| check_savepoint(e, b"fork a", b"fork b"),
    );
}

/// CAP-8671 CAP-8696 CAP-8721 CAP-8746 CAP-8771 CAP-8796 CAP-8821 CAP-8846: SQLite-NX authorizer sandbox + row HMAC seal chain copies #1..#8 x epistemic divergence (runtime uncertainty.rs): spread over perturbed probes equals an f64 reference and is 0 for identical probes.
#[test]
fn deep_vii_sandbox_divergence() {
    grid(
        4,
        DeepColumn::Divergence,
        &[8671, 8696, 8721, 8746, 8771, 8796, 8821, 8846],
        &|e| check_divergence(e, X),
    );
}

/// CAP-8672 CAP-8697 CAP-8722 CAP-8747 CAP-8772 CAP-8797 CAP-8822 CAP-8847: SQLite-NX authorizer sandbox + row HMAC seal chain copies #1..#8 x SQLite ACID persistence: state versions committed in transactions, an aborted transaction is invisible, reopen restores the database exactly.
#[test]
fn deep_vii_sandbox_sqlite_acid() {
    grid(
        4,
        DeepColumn::SqliteAcid,
        &[8672, 8697, 8722, 8747, 8772, 8797, 8822, 8847],
        &|e| check_sqlite_acid(e, &inputs(), &scratch("sql").join("s.db")),
    );
}

/// CAP-8675 CAP-8700 CAP-8725 CAP-8750 CAP-8775 CAP-8800 CAP-8825 CAP-8850: SQLite-NX authorizer sandbox + row HMAC seal chain copies #1..#8 x canary regression and self-healing fallback: corrupting the weights drops canary quality and the fallback restores it exactly.
#[test]
fn deep_vii_sandbox_canary() {
    grid(
        4,
        DeepColumn::CanaryGuard,
        &[8675, 8700, 8725, 8750, 8775, 8800, 8825, 8850],
        &|e| check_canary(e, &inputs(), 0.05),
    );
}

/// CAP-8676 CAP-8701 CAP-8726 CAP-8751 CAP-8776 CAP-8801 CAP-8826 CAP-8851: SQLite-NX authorizer sandbox + row HMAC seal chain copies #1..#8 x novelty-first scheduling: inputs that repeat earlier ones are scheduled after every new one, ordered by farthest-point distance over the engine's database-backed outputs.
#[test]
fn deep_vii_sandbox_novelty() {
    grid(
        4,
        DeepColumn::NoveltyScheduling,
        &[8676, 8701, 8726, 8751, 8776, 8801, 8826, 8851],
        &|e| check_novelty(e, &inputs()),
    );
}

/// CAP-8678 CAP-8703 CAP-8728 CAP-8753 CAP-8778 CAP-8803 CAP-8828 CAP-8853: SQLite-NX authorizer sandbox + row HMAC seal chain copies #1..#8 x bitemporal valid-time / transaction-time versioning: as-of queries before and after a correction load the right engine and database states.
#[test]
fn deep_vii_sandbox_bitemporal() {
    grid(
        4,
        DeepColumn::Bitemporal,
        &[8678, 8703, 8728, 8753, 8778, 8803, 8828, 8853],
        &|e| check_bitemporal(e, &[b"a1".to_vec(), b"b22".to_vec(), b"c333".to_vec()], X),
    );
}

/// CAP-8679 CAP-8704 CAP-8729 CAP-8754 CAP-8779 CAP-8804 CAP-8829 CAP-8854: SQLite-NX authorizer sandbox + row HMAC seal chain copies #1..#8 x outbound secret and PII scrubbing: planted AWS, sk- and GitHub keys and an e-mail never leave with the engine output.
#[test]
fn deep_vii_sandbox_outbound_scrub() {
    grid(
        4,
        DeepColumn::OutboundScrub,
        &[8679, 8704, 8729, 8754, 8779, 8804, 8829, 8854],
        &|e| check_outbound_scrub(e, X),
    );
}

/// CAP-8680 CAP-8705 CAP-8730 CAP-8755 CAP-8780 CAP-8805 CAP-8830 CAP-8855: SQLite-NX authorizer sandbox + row HMAC seal chain copies #1..#8 x inbound quarantine and benchmark floor: the healthy state is admitted, a corrupted candidate is refused and never becomes live.
#[test]
fn deep_vii_sandbox_quarantine() {
    grid(
        4,
        DeepColumn::QuarantineFloor,
        &[8680, 8705, 8730, 8755, 8780, 8805, 8830, 8855],
        &|e| check_quarantine(e, &inputs(), 0.9),
    );
}

/// CAP-8681 CAP-8706 CAP-8731 CAP-8756 CAP-8781 CAP-8806 CAP-8831 CAP-8856: SQLite-NX authorizer sandbox + row HMAC seal chain copies #1..#8 x proof-carrying execution receipt: a signed receipt verifies by signature and by re-execution on the rebuilt database; a changed output byte or a changed receipt field is refused.
#[test]
fn deep_vii_sandbox_proof_receipt() {
    grid(
        4,
        DeepColumn::ProofReceipt,
        &[8681, 8706, 8731, 8756, 8781, 8806, 8831, 8856],
        &|e| check_proof_receipt(e, X),
    );
}

/// CAP-8682 CAP-8707 CAP-8732 CAP-8757 CAP-8782 CAP-8807 CAP-8832 CAP-8857: SQLite-NX authorizer sandbox + row HMAC seal chain copies #1..#8 x latency / SLA governor: a generous contract delivers the plain output; a size-tight and a zero-latency contract withhold it and leave the engine and database state as before; calls beyond the cap are refused.
#[test]
fn deep_vii_sandbox_sla() {
    grid(
        4,
        DeepColumn::SlaGovernor,
        &[8682, 8707, 8732, 8757, 8782, 8807, 8832, 8857],
        &|e| check_sla(e, X),
    );
}

/// CAP-8683 CAP-8708 CAP-8733 CAP-8758 CAP-8783 CAP-8808 CAP-8833 CAP-8858: SQLite-NX authorizer sandbox + row HMAC seal chain copies #1..#8 x stack-trace attribution: the log line names exactly the state cells whose bytes changed (checked against an independent byte diff), stays one JSON-escaped line and parses back.
#[test]
fn deep_vii_sandbox_attribution() {
    grid(
        4,
        DeepColumn::Attribution,
        &[8683, 8708, 8733, 8758, 8783, 8808, 8833, 8858],
        &|e| check_attribution(e, X),
    );
}

/// CAP-8684 CAP-8709 CAP-8734 CAP-8759 CAP-8784 CAP-8809 CAP-8834 CAP-8859: SQLite-NX authorizer sandbox + row HMAC seal chain copies #1..#8 x surgical unlearning tombstones: after tombstoning one input the state, database contents included, equals a fresh run that never saw it, only the suffix is replayed, and the tombstoned input is refused afterwards.
#[test]
fn deep_vii_sandbox_tombstone() {
    grid(
        4,
        DeepColumn::Tombstone,
        &[8684, 8709, 8734, 8759, 8784, 8809, 8834, 8859],
        &|e| check_tombstone(e, &inputs(), 1),
    );
}

/// CAP-8685 CAP-8710 CAP-8735 CAP-8760 CAP-8785 CAP-8810 CAP-8835 CAP-8860: SQLite-NX authorizer sandbox + row HMAC seal chain copies #1..#8 x 60 Hz real-time telemetry (nexus-store telemetry bus, same stream as GET /v1/nexus/db/telemetry/stream): every database operation of the run is accounted for in delivered events plus coalesced counts, non-final events are at least one 60 Hz frame apart.
#[test]
fn deep_vii_sandbox_telemetry() {
    grid(
        4,
        DeepColumn::Telemetry,
        &[8685, 8710, 8735, 8760, 8785, 8810, 8835, 8860],
        &|e| check_db_telemetry(e),
    );
}

/// CAP-7863 CAP-7888 CAP-7913 CAP-7938 CAP-7963 CAP-7988 CAP-8013 CAP-8038: SQLite-NX latent cursor (H_state_delta cursor paging over the claim ledger) copies #1..#8 x io_uring / IoRing prefetch (nexus-fm-sys ring arena): the engine's saved state, database contents included, is written as 4 KiB cells and both arena slots are queued before the engine computes and reaped after it; the bytes equal the saved state and the engine loaded from the prefetched slot gives the same output (the reader-thread fallback does not count).
#[test]
fn deep_vii_cursor_prefetch() {
    grid(
        0,
        DeepColumn::Prefetch,
        &[7863, 7888, 7913, 7938, 7963, 7988, 8013, 8038],
        &|e| check_prefetch(e, X, &scratch("prefetch")),
    );
}

/// CAP-7873 CAP-7898 CAP-7923 CAP-7948 CAP-7973 CAP-7998 CAP-8023 CAP-8048: SQLite-NX latent cursor (H_state_delta cursor paging over the claim ledger) copies #1..#8 x Airlock >250-token interception: a short engine output passes through unchanged, an output over 250 tokens is intercepted by the real Airlock, archived byte-exact in SQLite and replaced by a smaller concept map.
#[test]
fn deep_vii_cursor_airlock() {
    grid(
        0,
        DeepColumn::AirlockInterception,
        &[7873, 7898, 7923, 7948, 7973, 7998, 8023, 8048],
        &|e| check_airlock_interception(e, X, &big()),
    );
}

/// CAP-7874 CAP-7899 CAP-7924 CAP-7949 CAP-7974 CAP-7999 CAP-8024 CAP-8049: SQLite-NX latent cursor (H_state_delta cursor paging over the claim ledger) copies #1..#8 x 512-D anchor alignment: engine outputs projected into the shared 512-D anchor space are unit-norm, identical runs and the same concepts in another order land on the same anchor, and a different output lands elsewhere.
#[test]
fn deep_vii_cursor_anchor() {
    grid(
        0,
        DeepColumn::AnchorAlignment,
        &[7874, 7899, 7924, 7949, 7974, 7999, 8024, 8049],
        &|e| check_anchor_alignment(e, X, b"vacuum the shard index"),
    );
}

/// CAP-8063 CAP-8088 CAP-8113 CAP-8138 CAP-8163 CAP-8188 CAP-8213 CAP-8238: SQLite-NX hybrid FTS5 BM25 + vector + graph co-processor copies #1..#8 x io_uring / IoRing prefetch (nexus-fm-sys ring arena): the engine's saved state, database contents included, is written as 4 KiB cells and both arena slots are queued before the engine computes and reaped after it; the bytes equal the saved state and the engine loaded from the prefetched slot gives the same output (the reader-thread fallback does not count).
#[test]
fn deep_vii_hybrid_prefetch() {
    grid(
        1,
        DeepColumn::Prefetch,
        &[8063, 8088, 8113, 8138, 8163, 8188, 8213, 8238],
        &|e| check_prefetch(e, X, &scratch("prefetch")),
    );
}

/// CAP-8073 CAP-8098 CAP-8123 CAP-8148 CAP-8173 CAP-8198 CAP-8223 CAP-8248: SQLite-NX hybrid FTS5 BM25 + vector + graph co-processor copies #1..#8 x Airlock >250-token interception: a short engine output passes through unchanged, an output over 250 tokens is intercepted by the real Airlock, archived byte-exact in SQLite and replaced by a smaller concept map.
#[test]
fn deep_vii_hybrid_airlock() {
    grid(
        1,
        DeepColumn::AirlockInterception,
        &[8073, 8098, 8123, 8148, 8173, 8198, 8223, 8248],
        &|e| check_airlock_interception(e, X, &big()),
    );
}

/// CAP-8074 CAP-8099 CAP-8124 CAP-8149 CAP-8174 CAP-8199 CAP-8224 CAP-8249: SQLite-NX hybrid FTS5 BM25 + vector + graph co-processor copies #1..#8 x 512-D anchor alignment: engine outputs projected into the shared 512-D anchor space are unit-norm, identical runs and the same concepts in another order land on the same anchor, and a different output lands elsewhere.
#[test]
fn deep_vii_hybrid_anchor() {
    grid(
        1,
        DeepColumn::AnchorAlignment,
        &[8074, 8099, 8124, 8149, 8174, 8199, 8224, 8249],
        &|e| check_anchor_alignment(e, X, b"vacuum the shard index"),
    );
}

/// CAP-8263 CAP-8288 CAP-8313 CAP-8338 CAP-8363 CAP-8388 CAP-8413 CAP-8438: SQLite-NX codebase AST / call-graph / taint twin (on-save sync + impact) copies #1..#8 x io_uring / IoRing prefetch (nexus-fm-sys ring arena): the engine's saved state, database contents included, is written as 4 KiB cells and both arena slots are queued before the engine computes and reaped after it; the bytes equal the saved state and the engine loaded from the prefetched slot gives the same output (the reader-thread fallback does not count).
#[test]
fn deep_vii_twin_prefetch() {
    grid(
        2,
        DeepColumn::Prefetch,
        &[8263, 8288, 8313, 8338, 8363, 8388, 8413, 8438],
        &|e| check_prefetch(e, X, &scratch("prefetch")),
    );
}

/// CAP-8273 CAP-8298 CAP-8323 CAP-8348 CAP-8373 CAP-8398 CAP-8423 CAP-8448: SQLite-NX codebase AST / call-graph / taint twin (on-save sync + impact) copies #1..#8 x Airlock >250-token interception: a short engine output passes through unchanged, an output over 250 tokens is intercepted by the real Airlock, archived byte-exact in SQLite and replaced by a smaller concept map.
#[test]
fn deep_vii_twin_airlock() {
    grid(
        2,
        DeepColumn::AirlockInterception,
        &[8273, 8298, 8323, 8348, 8373, 8398, 8423, 8448],
        &|e| check_airlock_interception(e, X, &big()),
    );
}

/// CAP-8274 CAP-8299 CAP-8324 CAP-8349 CAP-8374 CAP-8399 CAP-8424 CAP-8449: SQLite-NX codebase AST / call-graph / taint twin (on-save sync + impact) copies #1..#8 x 512-D anchor alignment: engine outputs projected into the shared 512-D anchor space are unit-norm, identical runs and the same concepts in another order land on the same anchor, and a different output lands elsewhere.
#[test]
fn deep_vii_twin_anchor() {
    grid(
        2,
        DeepColumn::AnchorAlignment,
        &[8274, 8299, 8324, 8349, 8374, 8399, 8424, 8449],
        &|e| check_anchor_alignment(e, X, b"vacuum the shard index"),
    );
}

/// CAP-8463 CAP-8488 CAP-8513 CAP-8538 CAP-8563 CAP-8588 CAP-8613 CAP-8638: SQLite-NX zero-BLOB artifact_exists + 4-mode Airlock slicer copies #1..#8 x io_uring / IoRing prefetch (nexus-fm-sys ring arena): the engine's saved state, database contents included, is written as 4 KiB cells and both arena slots are queued before the engine computes and reaped after it; the bytes equal the saved state and the engine loaded from the prefetched slot gives the same output (the reader-thread fallback does not count).
#[test]
fn deep_vii_slicer_prefetch() {
    grid(
        3,
        DeepColumn::Prefetch,
        &[8463, 8488, 8513, 8538, 8563, 8588, 8613, 8638],
        &|e| check_prefetch(e, X, &scratch("prefetch")),
    );
}

/// CAP-8473 CAP-8498 CAP-8523 CAP-8548 CAP-8573 CAP-8598 CAP-8623 CAP-8648: SQLite-NX zero-BLOB artifact_exists + 4-mode Airlock slicer copies #1..#8 x Airlock >250-token interception: a short engine output passes through unchanged, an output over 250 tokens is intercepted by the real Airlock, archived byte-exact in SQLite and replaced by a smaller concept map.
#[test]
fn deep_vii_slicer_airlock() {
    grid(
        3,
        DeepColumn::AirlockInterception,
        &[8473, 8498, 8523, 8548, 8573, 8598, 8623, 8648],
        &|e| check_airlock_interception(e, X, &big()),
    );
}

/// CAP-8474 CAP-8499 CAP-8524 CAP-8549 CAP-8574 CAP-8599 CAP-8624 CAP-8649: SQLite-NX zero-BLOB artifact_exists + 4-mode Airlock slicer copies #1..#8 x 512-D anchor alignment: engine outputs projected into the shared 512-D anchor space are unit-norm, identical runs and the same concepts in another order land on the same anchor, and a different output lands elsewhere.
#[test]
fn deep_vii_slicer_anchor() {
    grid(
        3,
        DeepColumn::AnchorAlignment,
        &[8474, 8499, 8524, 8549, 8574, 8599, 8624, 8649],
        &|e| check_anchor_alignment(e, X, b"vacuum the shard index"),
    );
}

/// CAP-8663 CAP-8688 CAP-8713 CAP-8738 CAP-8763 CAP-8788 CAP-8813 CAP-8838: SQLite-NX authorizer sandbox + row HMAC seal chain copies #1..#8 x io_uring / IoRing prefetch (nexus-fm-sys ring arena): the engine's saved state, database contents included, is written as 4 KiB cells and both arena slots are queued before the engine computes and reaped after it; the bytes equal the saved state and the engine loaded from the prefetched slot gives the same output (the reader-thread fallback does not count).
#[test]
fn deep_vii_sandbox_prefetch() {
    grid(
        4,
        DeepColumn::Prefetch,
        &[8663, 8688, 8713, 8738, 8763, 8788, 8813, 8838],
        &|e| check_prefetch(e, X, &scratch("prefetch")),
    );
}

/// CAP-8673 CAP-8698 CAP-8723 CAP-8748 CAP-8773 CAP-8798 CAP-8823 CAP-8848: SQLite-NX authorizer sandbox + row HMAC seal chain copies #1..#8 x Airlock >250-token interception: a short engine output passes through unchanged, an output over 250 tokens is intercepted by the real Airlock, archived byte-exact in SQLite and replaced by a smaller concept map.
#[test]
fn deep_vii_sandbox_airlock() {
    grid(
        4,
        DeepColumn::AirlockInterception,
        &[8673, 8698, 8723, 8748, 8773, 8798, 8823, 8848],
        &|e| check_airlock_interception(e, X, &big()),
    );
}

/// CAP-8674 CAP-8699 CAP-8724 CAP-8749 CAP-8774 CAP-8799 CAP-8824 CAP-8849: SQLite-NX authorizer sandbox + row HMAC seal chain copies #1..#8 x 512-D anchor alignment: engine outputs projected into the shared 512-D anchor space are unit-norm, identical runs and the same concepts in another order land on the same anchor, and a different output lands elsewhere.
#[test]
fn deep_vii_sandbox_anchor() {
    grid(
        4,
        DeepColumn::AnchorAlignment,
        &[8674, 8699, 8724, 8749, 8774, 8799, 8824, 8849],
        &|e| check_anchor_alignment(e, X, b"vacuum the shard index"),
    );
}

// ---- Column 16 (WebGPU / Vulkan host-visible co-execution), PC-only: every test is #[ignore]d so a cloud run shows `ignored`, never `ok`.
// Run on the owner's PC after the owner's yes (docs/security/gpu-safety-rules.md): NEXUS_GPU_CELLS=1 cargo test -p nexus-proxy --test fourth_mode_vii_deep_grid -- --ignored --test-threads=1
// All GPU work goes through nexus_runtime::fourth_mode_gpu_coexec -> nexus_ternary_kernels::gpu_safety (bounded, one job at a time, cancellable).

fn gpu_grid(topic: u8, want: &[u32; 8]) {
    grid(topic, DeepColumn::GpuCoExec, want, &|e| {
        nexus_runtime::fourth_mode_gpu_coexec::check_gpu_coexec(e, X)
    });
}

#[ignore = "needs the owner's yes (NEXUS_GPU_CELLS=1) and a hardware GPU adapter; run on the PC with --ignored"]
/// CAP-7877 CAP-7902 CAP-7927 CAP-7952 CAP-7977 CAP-8002 CAP-8027 CAP-8052: SQLite-NX latent cursor (H_state_delta cursor paging over the claim ledger) copies #1..#8 x WebGPU / Vulkan host-visible buffer co-execution: the engine's input, real output and saved state are uploaded through host-visible buffers, digested by a bounded GPU kernel while a CPU thread digests the same bytes, read back, and must agree; a flipped byte must change the GPU digest (PC-only: needs NEXUS_GPU_CELLS=1 and a hardware adapter).
#[test]
fn deep_vii_gpu_coexec_t0() {
    gpu_grid(0, &[7877, 7902, 7927, 7952, 7977, 8002, 8027, 8052]);
}

#[ignore = "needs the owner's yes (NEXUS_GPU_CELLS=1) and a hardware GPU adapter; run on the PC with --ignored"]
/// CAP-8077 CAP-8102 CAP-8127 CAP-8152 CAP-8177 CAP-8202 CAP-8227 CAP-8252: SQLite-NX hybrid FTS5 BM25 + vector + graph co-processor copies #1..#8 x WebGPU / Vulkan host-visible buffer co-execution: the engine's input, real output and saved state are uploaded through host-visible buffers, digested by a bounded GPU kernel while a CPU thread digests the same bytes, read back, and must agree; a flipped byte must change the GPU digest (PC-only: needs NEXUS_GPU_CELLS=1 and a hardware adapter).
#[test]
fn deep_vii_gpu_coexec_t1() {
    gpu_grid(1, &[8077, 8102, 8127, 8152, 8177, 8202, 8227, 8252]);
}

#[ignore = "needs the owner's yes (NEXUS_GPU_CELLS=1) and a hardware GPU adapter; run on the PC with --ignored"]
/// CAP-8277 CAP-8302 CAP-8327 CAP-8352 CAP-8377 CAP-8402 CAP-8427 CAP-8452: SQLite-NX codebase AST / call-graph / taint twin (on-save sync + impact) copies #1..#8 x WebGPU / Vulkan host-visible buffer co-execution: the engine's input, real output and saved state are uploaded through host-visible buffers, digested by a bounded GPU kernel while a CPU thread digests the same bytes, read back, and must agree; a flipped byte must change the GPU digest (PC-only: needs NEXUS_GPU_CELLS=1 and a hardware adapter).
#[test]
fn deep_vii_gpu_coexec_t2() {
    gpu_grid(2, &[8277, 8302, 8327, 8352, 8377, 8402, 8427, 8452]);
}

#[ignore = "needs the owner's yes (NEXUS_GPU_CELLS=1) and a hardware GPU adapter; run on the PC with --ignored"]
/// CAP-8477 CAP-8502 CAP-8527 CAP-8552 CAP-8577 CAP-8602 CAP-8627 CAP-8652: SQLite-NX zero-BLOB artifact_exists + 4-mode Airlock slicer copies #1..#8 x WebGPU / Vulkan host-visible buffer co-execution: the engine's input, real output and saved state are uploaded through host-visible buffers, digested by a bounded GPU kernel while a CPU thread digests the same bytes, read back, and must agree; a flipped byte must change the GPU digest (PC-only: needs NEXUS_GPU_CELLS=1 and a hardware adapter).
#[test]
fn deep_vii_gpu_coexec_t3() {
    gpu_grid(3, &[8477, 8502, 8527, 8552, 8577, 8602, 8627, 8652]);
}

#[ignore = "needs the owner's yes (NEXUS_GPU_CELLS=1) and a hardware GPU adapter; run on the PC with --ignored"]
/// CAP-8677 CAP-8702 CAP-8727 CAP-8752 CAP-8777 CAP-8802 CAP-8827 CAP-8852: SQLite-NX authorizer sandbox + row HMAC seal chain copies #1..#8 x WebGPU / Vulkan host-visible buffer co-execution: the engine's input, real output and saved state are uploaded through host-visible buffers, digested by a bounded GPU kernel while a CPU thread digests the same bytes, read back, and must agree; a flipped byte must change the GPU digest (PC-only: needs NEXUS_GPU_CELLS=1 and a hardware adapter).
#[test]
fn deep_vii_gpu_coexec_t4() {
    gpu_grid(4, &[8677, 8702, 8727, 8752, 8777, 8802, 8827, 8852]);
}
