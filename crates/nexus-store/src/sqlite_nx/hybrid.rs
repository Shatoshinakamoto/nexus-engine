// =============================================================================
// File: crates/nexus-store/src/sqlite_nx/hybrid.rs
// Purpose: Hybrid tri-engine retrieval (CAP-242, API CAP-540): FTS5 BM25 + float32 cosine +
//          recursive-CTE graph walk over bitemporal documents, all read inside ONE SQLite
//          transaction (one snapshot), fused with reciprocal rank fusion (RRF, k = 60).
//          Documents are versioned like ledger claims (valid time + transaction time), so a
//          query can ask "as of" any point; `contradicts` edges between documents are returned
//          with the hits instead of being dropped (contradiction preservation).
// Inputs:  tenant, document bodies / embeddings / edges, query text, optional query vector,
//          graph seeds, as-of times (all untrusted).
// Outputs: ranked hits with each engine's rank, and contradiction pairs.
// Security controls:
//   - CWE-89: FTS5 MATCH text is rebuilt from an alphanumeric token allow-list, each token
//     double-quoted, then bound as a parameter; graph seeds are bound as a JSON array.
//   - CWE-400: caps on k (100), depth (5), seeds (32), vector dims (4096), candidates (200
//     per engine) and the number of documents scanned for cosine (50,000).
//   - CWE-20: finite-float check on embeddings; relation allow-list.
// Dependencies: rusqlite (FTS5 + JSON1 are in the bundled SQLite), crate embedding helpers.
// =============================================================================

use super::{validate_tenant, validate_text, SqliteNx, MAX_BODY_BYTES, TIME_MAX};
use crate::{
    compute_deterministic_embedding, cosine_similarity, decode_embedding_blob,
    encode_embedding_blob, StoreError,
};
use rusqlite::{params, TransactionBehavior};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// RRF constant from Cormack et al. 2009.
pub const RRF_K: f64 = 60.0;
pub const MAX_K: usize = 100;
pub const MAX_DEPTH: usize = 5;
pub const MAX_SEEDS: usize = 32;
pub const MAX_DIMS: usize = 4096;
/// Candidates kept per engine before fusion.
pub const ENGINE_CANDIDATES: usize = 200;
/// Most documents scanned for cosine in one query.
pub const MAX_VECTOR_SCAN: usize = 50_000;
/// Default embedding size when the caller gives none.
pub const DEFAULT_DIMS: usize = 64;
/// Document-to-document relations.
pub const DOC_RELATIONS: &[&str] = &["links", "cites", "contradicts"];

/// A hybrid query (all fields optional except `text` or `vector` or `seeds`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HybridQuery {
    #[serde(default)]
    pub text: String,
    #[serde(default)]
    pub vector: Option<Vec<f32>>,
    /// Graph-walk start documents; empty = the top 3 lexical hits.
    #[serde(default)]
    pub seeds: Vec<String>,
    #[serde(default = "default_depth")]
    pub depth: usize,
    #[serde(default = "default_k")]
    pub k: usize,
    /// Valid-time point; None = now (i64::MAX - 1 means "latest").
    #[serde(default)]
    pub valid_at: Option<i64>,
    /// Transaction-time point; None = latest belief.
    #[serde(default)]
    pub known_at: Option<i64>,
}

impl Default for HybridQuery {
    /// Same defaults as the JSON form: depth 2, k 10, everything else empty / latest.
    fn default() -> Self {
        Self {
            text: String::new(),
            vector: None,
            seeds: Vec::new(),
            depth: default_depth(),
            k: default_k(),
            valid_at: None,
            known_at: None,
        }
    }
}

fn default_depth() -> usize {
    2
}
fn default_k() -> usize {
    10
}

/// One fused hit; ranks are 1-indexed, None = engine did not return the document.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HybridHit {
    pub doc_id: String,
    pub body: String,
    pub rrf_score: f64,
    pub lexical_rank: Option<usize>,
    pub vector_rank: Option<usize>,
    pub graph_rank: Option<usize>,
    pub graph_hops: Option<usize>,
}

/// Fused result plus preserved contradictions (pairs touching any hit).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HybridResult {
    pub hits: Vec<HybridHit>,
    pub contradictions: Vec<(String, String)>,
    /// Each engine's ranked candidate list, for audit and reproduction.
    pub lexical: Vec<String>,
    pub vector: Vec<String>,
    pub graph: Vec<(String, usize)>,
}

/// Builds a safe FTS5 MATCH expression: alphanumeric tokens only, each quoted, OR-joined.
///
/// # Security
/// Removes every FTS5 operator and quote, so model text cannot change the query (CWE-89).
pub fn fts5_or_query(text: &str) -> Option<String> {
    let mut seen = BTreeSet::new();
    let toks: Vec<String> = text
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|t| !t.is_empty() && t.len() <= 64)
        .map(|t| t.to_ascii_lowercase())
        .filter(|t| !matches!(t.as_str(), "and" | "or" | "not" | "near"))
        .filter(|t| seen.insert(t.clone()))
        .take(32)
        .map(|t| format!("\"{t}\""))
        .collect();
    if toks.is_empty() {
        None
    } else {
        Some(toks.join(" OR "))
    }
}

/// Reciprocal rank fusion of ranked lists (1-indexed ranks), ties broken by id.
pub fn rrf_fuse(lists: &[&[String]]) -> Vec<(String, f64)> {
    let mut score: BTreeMap<String, f64> = BTreeMap::new();
    for list in lists {
        for (i, id) in list.iter().enumerate() {
            *score.entry(id.clone()).or_default() += 1.0 / (RRF_K + (i + 1) as f64);
        }
    }
    let mut v: Vec<(String, f64)> = score.into_iter().collect();
    v.sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    v
}

fn check_vector(v: &[f32]) -> Result<(), StoreError> {
    if v.is_empty() || v.len() > MAX_DIMS || v.iter().any(|x| !x.is_finite()) {
        return Err(StoreError::Validation(format!(
            "embedding must be 1..={MAX_DIMS} finite floats"
        )));
    }
    Ok(())
}

impl SqliteNx {
    /// Stores a document version. If `doc_id` already has a believed version, that version's
    /// transaction time closes at `now` (it stays visible to earlier `known_at`).
    #[allow(clippy::too_many_arguments)]
    pub fn put_doc(
        &self,
        tenant: &str,
        doc_id: &str,
        body: &str,
        embedding: Option<&[f32]>,
        valid_from: i64,
        valid_until: Option<i64>,
        now: i64,
    ) -> Result<(), StoreError> {
        validate_tenant(tenant)?;
        validate_text("doc_id", doc_id, 256)?;
        validate_text("body", body, MAX_BODY_BYTES)?;
        let vu = valid_until.unwrap_or(TIME_MAX);
        if valid_from >= vu || now == TIME_MAX {
            return Err(StoreError::Validation("bad valid time or now".into()));
        }
        let emb = match embedding {
            Some(e) => {
                check_vector(e)?;
                e.to_vec()
            }
            None => compute_deterministic_embedding(body, DEFAULT_DIMS),
        };
        let mut conn = self.lock();
        let tx = crate::conncell::begin_write(&mut conn, TransactionBehavior::Immediate)?;
        let newer: i64 = tx.query_row(
            "SELECT COUNT(*) FROM nx_docs WHERE tenant = ?1 AND doc_id = ?2 AND superseded_at = ?3 AND recorded_at >= ?4",
            params![tenant, doc_id, TIME_MAX, now],
            |r| r.get(0),
        )?;
        if newer > 0 {
            return Err(StoreError::Validation(
                "now must be after the current version".into(),
            ));
        }
        tx.execute(
            "UPDATE nx_docs SET superseded_at = ?1 WHERE tenant = ?2 AND doc_id = ?3 AND superseded_at = ?4",
            params![now, tenant, doc_id, TIME_MAX],
        )?;
        tx.execute(
            "INSERT INTO nx_docs (tenant, doc_id, body, embedding, valid_from, valid_until, recorded_at, superseded_at) \
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8)",
            params![tenant, doc_id, body, encode_embedding_blob(&emb), valid_from, vu, now, TIME_MAX],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Adds a document edge (`links`, `cites`, `contradicts`).
    pub fn link_docs(
        &self,
        tenant: &str,
        src: &str,
        dst: &str,
        relation: &str,
    ) -> Result<(), StoreError> {
        validate_tenant(tenant)?;
        validate_text("src", src, 256)?;
        validate_text("dst", dst, 256)?;
        if !DOC_RELATIONS.contains(&relation) || src == dst {
            return Err(StoreError::Validation(
                "relation must be links|cites|contradicts, src != dst".into(),
            ));
        }
        self.lock().execute(
            "INSERT OR IGNORE INTO nx_doc_edges (tenant, src, dst, relation) VALUES (?1,?2,?3,?4)",
            params![tenant, src, dst, relation],
        )?;
        Ok(())
    }

    /// Runs a hybrid query. See [`SqliteNx::hybrid_query_probe`].
    pub fn hybrid_query(&self, tenant: &str, q: &HybridQuery) -> Result<HybridResult, StoreError> {
        self.hybrid_query_probe(tenant, q, &mut |_| {})
    }

    /// Runs a hybrid query; `probe(stage)` is called between engines ("lexical", "vector",
    /// "graph") while the read transaction is open. Production callers pass a no-op; tests
    /// use it to write through a second connection and prove all three engines read the same
    /// snapshot (CAP-242 "one atomic query").
    ///
    /// # Security
    /// Every bound is checked before any SQL runs (CWE-400); text goes through
    /// [`fts5_or_query`] (CWE-89).
    pub fn hybrid_query_probe(
        &self,
        tenant: &str,
        q: &HybridQuery,
        probe: &mut dyn FnMut(&str),
    ) -> Result<HybridResult, StoreError> {
        validate_tenant(tenant)?;
        if q.text.len() > 4096
            || q.k == 0
            || q.k > MAX_K
            || q.depth > MAX_DEPTH
            || q.seeds.len() > MAX_SEEDS
        {
            return Err(StoreError::Validation(format!(
                "text <= 4096 bytes, 1 <= k <= {MAX_K}, depth <= {MAX_DEPTH}, seeds <= {MAX_SEEDS}"
            )));
        }
        if let Some(v) = &q.vector {
            check_vector(v)?;
        }
        let valid_at = q.valid_at.unwrap_or(TIME_MAX - 1);
        let known_at = q.known_at.unwrap_or(TIME_MAX - 1);
        let mut conn = self.lock();
        // One DEFERRED transaction: the first SELECT pins the snapshot every engine reads.
        let tx = crate::conncell::begin_write(&mut conn, TransactionBehavior::Deferred)?;

        // --- Engine 1: FTS5 BM25 (lower bm25() = better).
        let mut lexical: Vec<String> = Vec::new();
        if let Some(m) = fts5_or_query(&q.text) {
            let mut st = tx.prepare(
                "SELECT d.doc_id FROM nx_docs_fts JOIN nx_docs d ON d.rowid = nx_docs_fts.rowid \
                 WHERE nx_docs_fts MATCH ?1 AND d.tenant = ?2 AND d.valid_from <= ?3 AND ?3 < d.valid_until \
                 AND d.recorded_at <= ?4 AND ?4 < d.superseded_at \
                 ORDER BY bm25(nx_docs_fts), d.doc_id LIMIT ?5",
            )?;
            lexical = st
                .query_map(
                    params![m, tenant, valid_at, known_at, ENGINE_CANDIDATES as i64],
                    |r| r.get(0),
                )?
                .collect::<Result<_, _>>()?;
        } else {
            // Pin the snapshot even without lexical terms.
            tx.query_row(
                "SELECT COUNT(*) FROM nx_docs WHERE tenant = ?1",
                params![tenant],
                |r| r.get::<_, i64>(0),
            )?;
        }
        probe("lexical");

        // --- Engine 2: cosine over visible documents.
        let qvec = match &q.vector {
            Some(v) => Some(v.clone()),
            None if !q.text.is_empty() => {
                Some(compute_deterministic_embedding(&q.text, DEFAULT_DIMS))
            }
            None => None,
        };
        let mut vector: Vec<String> = Vec::new();
        if let Some(qv) = qvec {
            let mut st = tx.prepare(
                "SELECT doc_id, embedding FROM nx_docs WHERE tenant = ?1 AND valid_from <= ?2 AND ?2 < valid_until \
                 AND recorded_at <= ?3 AND ?3 < superseded_at LIMIT ?4",
            )?;
            let rows = st
                .query_map(
                    params![tenant, valid_at, known_at, MAX_VECTOR_SCAN as i64],
                    |r| Ok((r.get::<_, String>(0)?, r.get::<_, Vec<u8>>(1)?)),
                )?
                .collect::<Result<Vec<_>, _>>()?;
            let mut scored: Vec<(f64, String)> = Vec::new();
            for (id, blob) in rows {
                let e = decode_embedding_blob(&blob)?;
                if e.len() == qv.len() {
                    scored.push((cosine_similarity(&qv, &e), id));
                }
            }
            scored.sort_by(|a, b| b.0.total_cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
            vector = scored
                .into_iter()
                .take(ENGINE_CANDIDATES)
                .map(|x| x.1)
                .collect();
        }
        probe("vector");

        // --- Engine 3: recursive CTE walk over links/cites from the seeds.
        let seeds: Vec<String> = if q.seeds.is_empty() {
            lexical.iter().take(3).cloned().collect()
        } else {
            q.seeds.clone()
        };
        let mut graph: Vec<(String, usize)> = Vec::new();
        if !seeds.is_empty() {
            let seeds_json = serde_json::to_string(&seeds)?;
            let mut st = tx.prepare(
                "WITH RECURSIVE walk(id, hop) AS ( \
                   SELECT value, 0 FROM json_each(?1) \
                   UNION SELECT e.dst, w.hop + 1 FROM walk w JOIN nx_doc_edges e \
                     ON e.tenant = ?2 AND e.src = w.id AND e.relation IN ('links','cites') WHERE w.hop < ?3) \
                 SELECT w.id, MIN(w.hop) AS h FROM walk w \
                 WHERE EXISTS (SELECT 1 FROM nx_docs d WHERE d.tenant = ?2 AND d.doc_id = w.id \
                   AND d.valid_from <= ?4 AND ?4 < d.valid_until AND d.recorded_at <= ?5 AND ?5 < d.superseded_at) \
                 GROUP BY w.id ORDER BY h, w.id LIMIT ?6",
            )?;
            graph = st
                .query_map(
                    params![
                        seeds_json,
                        tenant,
                        q.depth as i64,
                        valid_at,
                        known_at,
                        ENGINE_CANDIDATES as i64
                    ],
                    |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)? as usize)),
                )?
                .collect::<Result<_, _>>()?;
        }
        probe("graph");

        // --- Fusion.
        let graph_ids: Vec<String> = graph.iter().map(|g| g.0.clone()).collect();
        let fused = rrf_fuse(&[&lexical, &vector, &graph_ids]);
        let rank_of = |l: &[String], id: &str| l.iter().position(|x| x == id).map(|p| p + 1);
        let mut hits = Vec::new();
        for (id, score) in fused.into_iter().take(q.k) {
            let body: String = tx.query_row(
                "SELECT body FROM nx_docs WHERE tenant = ?1 AND doc_id = ?2 AND valid_from <= ?3 AND ?3 < valid_until \
                 AND recorded_at <= ?4 AND ?4 < superseded_at ORDER BY recorded_at DESC LIMIT 1",
                params![tenant, id, valid_at, known_at],
                |r| r.get(0),
            )?;
            hits.push(HybridHit {
                lexical_rank: rank_of(&lexical, &id),
                vector_rank: rank_of(&vector, &id),
                graph_rank: rank_of(&graph_ids, &id),
                graph_hops: graph.iter().find(|g| g.0 == id).map(|g| g.1),
                doc_id: id,
                body,
                rrf_score: score,
            });
        }
        let hit_ids: BTreeSet<&str> = hits.iter().map(|h| h.doc_id.as_str()).collect();
        let mut st = tx.prepare(
            "SELECT src, dst FROM nx_doc_edges WHERE tenant = ?1 AND relation = 'contradicts' ORDER BY src, dst",
        )?;
        let contradictions = st
            .query_map(params![tenant], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
            })?
            .collect::<Result<Vec<_>, _>>()?
            .into_iter()
            .filter(|(a, b)| hit_ids.contains(a.as_str()) || hit_ids.contains(b.as_str()))
            .collect();
        drop(st);
        tx.commit()?;
        // Telemetry (off unless enabled): how many of the three engines contributed (coverage).
        let engines = [!lexical.is_empty(), !vector.is_empty(), !graph.is_empty()]
            .iter()
            .filter(|x| **x)
            .count();
        crate::telemetry::publish(
            "db.hybrid",
            "query",
            crate::telemetry::TelemetryKind::Coverage,
            engines as f64,
            Some(3.0),
            true,
        );
        Ok(HybridResult {
            hits,
            contradictions,
            lexical,
            vector,
            graph,
        })
    }
}
