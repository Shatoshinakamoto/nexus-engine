// =============================================================================
// Security references in this file: CWE-20, CWE-400, CWE-190, CWE-89, NIST SI-7 (cited in the comments below).
//
// File: crates/nexus-store/src/sqlite_nx/embed.rs
// Purpose: Deterministic hash-embedding fallback + pluggable 1.58-bit neural micro-embedder,
//          with every stored vector versioned by `embedding_model_id` (fourth mode CAP-259).
//            - `Embedder` trait: model id, dims, embed(text) -> Result<Vec<f32>>.
//            - `HashEmbedder`: the zero-dependency feature-hash trigram embedder
//              (`crate::compute_deterministic_embedding`), id `nx-hash-trigram-v1/<dims>`.
//            - `TernaryMicroEmbedder`: a 2-layer MLP whose weights are ternary {-1, 0, +1}
//              (1.58 bits of information each, packed 2 bits per weight) with one f32 scale per
//              layer, loaded from an `.nxte` blob (magic `NXTE1`). Input = hashed character
//              trigram counts; hidden = ReLU; output L2-normalised. Its id is
//              `nx-ternary-<sha256(blob)[..16 hex]>`, so new weights are a new model id.
//            - `EmbedderChain`: primary embedder with automatic fallback to the hash embedder
//              when the primary fails; the vector records which model really produced it.
//            - nx_vectors: (tenant, key, model_id, dims, text, vec). Nearest-neighbour search only
//              compares vectors of the SAME model id; vectors of other ids are reported as
//              stale and can be re-embedded, so a model change never silently mixes spaces.
// Inputs:  texts (<= 1 MiB), `.nxte` blobs from the operator (untrusted bytes: fully validated).
// Outputs: vectors, ranked keys, stale counts.
// Security controls:
//   - CWE-20 / CWE-400 / CWE-190: `.nxte` header dims capped (in <= 65,536, hidden/out <= 4,096),
//     exact length check with checked arithmetic before any allocation; finite scales only.
//   - CWE-89: bound parameters only.
//   - Model provenance: model id = content hash of the weights (NIST SI-7).
// Dependencies: rusqlite, sha2, crate helpers.
// =============================================================================

use super::{validate_tenant, SqliteNx, MAX_BODY_BYTES};
use crate::{
    compute_deterministic_embedding, cosine_similarity, decode_embedding_blob,
    encode_embedding_blob, StoreError,
};
use rusqlite::params;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub(crate) const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS nx_vectors (
    tenant TEXT NOT NULL,
    key TEXT NOT NULL,
    model_id TEXT NOT NULL,
    dims INTEGER NOT NULL CHECK (dims > 0),
    text TEXT NOT NULL,
    vec BLOB NOT NULL,
    PRIMARY KEY (tenant, key)
);
CREATE INDEX IF NOT EXISTS nx_vectors_model ON nx_vectors(tenant, model_id);
"#;

/// `.nxte` magic.
pub const NXTE_MAGIC: &[u8; 5] = b"NXTE1";
const MAX_IN: usize = 65_536;
const MAX_HIDDEN: usize = 4_096;
/// Most vectors one search scans (CWE-400).
pub const MAX_VECTOR_SCAN: usize = 200_000;

/// A text embedder.
pub trait Embedder: Send + Sync {
    /// Stable id of the model (changes whenever its outputs could change).
    fn model_id(&self) -> String;
    /// Output dimension.
    fn dims(&self) -> usize;
    /// Embeds one text.
    fn embed(&self, text: &str) -> Result<Vec<f32>, StoreError>;
}

/// The deterministic trigram feature-hash embedder (always available, offline).
#[derive(Debug, Clone, Copy)]
pub struct HashEmbedder {
    pub dims: usize,
}

impl Embedder for HashEmbedder {
    fn model_id(&self) -> String {
        format!("nx-hash-trigram-v1/{}", self.dims)
    }
    fn dims(&self) -> usize {
        self.dims
    }
    fn embed(&self, text: &str) -> Result<Vec<f32>, StoreError> {
        Ok(compute_deterministic_embedding(text, self.dims))
    }
}

/// A 1.58-bit (ternary) two-layer MLP micro-embedder.
#[derive(Debug, Clone)]
pub struct TernaryMicroEmbedder {
    in_dims: usize,
    hidden: usize,
    out: usize,
    /// Row-major ternary weights, values in {-1, 0, 1}.
    w1: Vec<i8>,
    w2: Vec<i8>,
    s1: f32,
    s2: f32,
    id: String,
}

fn pack_ternary(w: &[i8], out: &mut Vec<u8>) {
    for chunk in w.chunks(4) {
        let mut b = 0u8;
        for (i, &v) in chunk.iter().enumerate() {
            let code = match v {
                0 => 0u8,
                1 => 1,
                _ => 2, // -1
            };
            b |= code << (2 * i);
        }
        out.push(b);
    }
}

fn unpack_ternary(bytes: &[u8], n: usize) -> Result<Vec<i8>, StoreError> {
    let mut w = Vec::with_capacity(n);
    for i in 0..n {
        let code = (bytes[i / 4] >> (2 * (i % 4))) & 3;
        w.push(match code {
            0 => 0,
            1 => 1,
            2 => -1,
            _ => {
                return Err(StoreError::Validation(
                    "invalid ternary code 3 in .nxte".into(),
                ))
            }
        });
    }
    Ok(w)
}

impl TernaryMicroEmbedder {
    /// Serialises weights to an `.nxte` blob:
    /// magic(5) | in u32 | hidden u32 | out u32 | s1 f32 | s2 f32 | packed w1 | packed w2 (little endian).
    pub fn to_nxte(
        in_dims: usize,
        hidden: usize,
        out: usize,
        w1: &[i8],
        w2: &[i8],
        s1: f32,
        s2: f32,
    ) -> Vec<u8> {
        let mut b = Vec::new();
        b.extend_from_slice(NXTE_MAGIC);
        for v in [in_dims as u32, hidden as u32, out as u32] {
            b.extend_from_slice(&v.to_le_bytes());
        }
        b.extend_from_slice(&s1.to_le_bytes());
        b.extend_from_slice(&s2.to_le_bytes());
        pack_ternary(w1, &mut b);
        pack_ternary(w2, &mut b);
        b
    }

    /// Parses and validates an `.nxte` blob.
    ///
    /// # Security
    /// Every size is bounded and the total length is checked with checked arithmetic before
    /// allocating (CWE-190, CWE-400); codes outside {0,1,2} are rejected.
    pub fn from_nxte(blob: &[u8]) -> Result<Self, StoreError> {
        let bad = |m: &str| StoreError::Validation(format!("invalid .nxte: {m}"));
        if blob.len() < 25 || &blob[..5] != NXTE_MAGIC {
            return Err(bad("magic"));
        }
        let u = |o: usize| {
            u32::from_le_bytes([blob[o], blob[o + 1], blob[o + 2], blob[o + 3]]) as usize
        };
        let (in_dims, hidden, out) = (u(5), u(9), u(13));
        if in_dims == 0
            || in_dims > MAX_IN
            || hidden == 0
            || hidden > MAX_HIDDEN
            || out == 0
            || out > MAX_HIDDEN
        {
            return Err(bad("dims"));
        }
        let s1 = f32::from_le_bytes([blob[17], blob[18], blob[19], blob[20]]);
        let s2 = f32::from_le_bytes([blob[21], blob[22], blob[23], blob[24]]);
        if !(s1.is_finite() && s2.is_finite() && s1 > 0.0 && s2 > 0.0) {
            return Err(bad("scales"));
        }
        let n1 = in_dims.checked_mul(hidden).ok_or_else(|| bad("size"))?;
        let n2 = hidden.checked_mul(out).ok_or_else(|| bad("size"))?;
        let (b1, b2) = (n1.div_ceil(4), n2.div_ceil(4));
        if blob.len()
            != 25usize
                .checked_add(b1)
                .and_then(|x| x.checked_add(b2))
                .ok_or_else(|| bad("size"))?
        {
            return Err(bad("length"));
        }
        let w1 = unpack_ternary(&blob[25..25 + b1], n1)?;
        let w2 = unpack_ternary(&blob[25 + b1..], n2)?;
        let id = format!("nx-ternary-{}", &hex::encode(Sha256::digest(blob))[..16]);
        Ok(Self {
            in_dims,
            hidden,
            out,
            w1,
            w2,
            s1,
            s2,
            id,
        })
    }

    /// Bits of weight storage per parameter (2 bits packed; 1.58 bits of information).
    pub fn packed_bytes(&self) -> usize {
        self.w1.len().div_ceil(4) + self.w2.len().div_ceil(4)
    }

    fn features(&self, text: &str) -> Vec<f32> {
        let mut f = vec![0f32; self.in_dims];
        let lower: Vec<char> = text.to_lowercase().chars().collect();
        for w in lower.windows(3) {
            let s: String = w.iter().collect();
            let h = Sha256::digest(s.as_bytes());
            let idx = (u32::from_le_bytes([h[0], h[1], h[2], h[3]]) as usize) % self.in_dims;
            f[idx] += 1.0;
        }
        f
    }
}

impl Embedder for TernaryMicroEmbedder {
    fn model_id(&self) -> String {
        self.id.clone()
    }
    fn dims(&self) -> usize {
        self.out
    }
    fn embed(&self, text: &str) -> Result<Vec<f32>, StoreError> {
        if text.len() > MAX_BODY_BYTES {
            return Err(StoreError::Validation("text too large".into()));
        }
        let x = self.features(text);
        // Ternary matmul: only additions / subtractions, then one scale per layer.
        let mut h = vec![0f32; self.hidden];
        for (j, hj) in h.iter_mut().enumerate() {
            let mut acc = 0f32;
            for (i, &xi) in x.iter().enumerate() {
                match self.w1[i * self.hidden + j] {
                    1 => acc += xi,
                    -1 => acc -= xi,
                    _ => {}
                }
            }
            *hj = (acc * self.s1).max(0.0);
        }
        let mut y = vec![0f32; self.out];
        for (k, yk) in y.iter_mut().enumerate() {
            let mut acc = 0f32;
            for (j, &hj) in h.iter().enumerate() {
                match self.w2[j * self.out + k] {
                    1 => acc += hj,
                    -1 => acc -= hj,
                    _ => {}
                }
            }
            *yk = acc * self.s2;
        }
        let norm = y.iter().map(|v| v * v).sum::<f32>().sqrt();
        if norm > 0.0 {
            y.iter_mut().for_each(|v| *v /= norm);
        }
        Ok(y)
    }
}

/// Primary embedder with automatic fallback to the deterministic hash embedder.
pub struct EmbedderChain {
    pub primary: Option<Box<dyn Embedder>>,
    pub fallback: HashEmbedder,
}

impl EmbedderChain {
    /// Embeds with the primary; on error (or no primary) uses the fallback. Returns the vector
    /// AND the model id that actually produced it.
    pub fn embed(&self, text: &str) -> (Vec<f32>, String) {
        if let Some(p) = &self.primary {
            if let Ok(v) = p.embed(text) {
                return (v, p.model_id());
            }
        }
        (
            compute_deterministic_embedding(text, self.fallback.dims),
            self.fallback.model_id(),
        )
    }
}

/// Search result.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct VectorSearch {
    pub hits: Vec<(String, f64)>,
    /// Vectors skipped because they were made by another model id.
    pub stale: usize,
}

impl SqliteNx {
    /// Embeds `text` with `emb` and stores it under `key`, tagged with the model id.
    pub fn put_vector(
        &self,
        tenant: &str,
        key: &str,
        emb: &dyn Embedder,
        text: &str,
    ) -> Result<String, StoreError> {
        let v = emb.embed(text)?;
        self.put_vector_raw(tenant, key, &emb.model_id(), &v, text)
    }

    /// Stores a precomputed vector with its model id (used by `EmbedderChain`).
    pub fn put_vector_raw(
        &self,
        tenant: &str,
        key: &str,
        model_id: &str,
        v: &[f32],
        text: &str,
    ) -> Result<String, StoreError> {
        validate_tenant(tenant)?;
        super::validate_text("key", key, 256)?;
        super::validate_text("model_id", model_id, 128)?;
        super::validate_text("text", text, MAX_BODY_BYTES)?;
        if v.is_empty() || v.len() > 8192 || v.iter().any(|x| !x.is_finite()) {
            return Err(StoreError::Validation(
                "vector must be 1..=8192 finite values".into(),
            ));
        }
        let conn = self.lock();
        conn.execute(
            "INSERT INTO nx_vectors(tenant, key, model_id, dims, text, vec) VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(tenant, key) DO UPDATE SET model_id = excluded.model_id, dims = excluded.dims,
                 text = excluded.text, vec = excluded.vec",
            params![tenant, key, model_id, v.len() as i64, text, encode_embedding_blob(v)],
        )?;
        Ok(model_id.to_string())
    }

    /// Top-k by cosine among vectors of `emb`'s model id only.
    pub fn nearest_vectors(
        &self,
        tenant: &str,
        emb: &dyn Embedder,
        query: &str,
        k: usize,
    ) -> Result<VectorSearch, StoreError> {
        validate_tenant(tenant)?;
        let q = emb.embed(query)?;
        let mid = emb.model_id();
        let conn = self.lock();
        let stale: i64 = conn.query_row(
            "SELECT COUNT(*) FROM nx_vectors WHERE tenant = ?1 AND model_id <> ?2",
            params![tenant, mid],
            |r| r.get(0),
        )?;
        let mut st = conn.prepare(
            "SELECT key, vec FROM nx_vectors WHERE tenant = ?1 AND model_id = ?2 LIMIT ?3",
        )?;
        let mut hits = Vec::new();
        let mut rows = st.query(params![tenant, mid, MAX_VECTOR_SCAN as i64])?;
        while let Some(r) = rows.next()? {
            let key: String = r.get(0)?;
            let v = decode_embedding_blob(&r.get::<_, Vec<u8>>(1)?)?;
            hits.push((key, cosine_similarity(&q, &v)));
        }
        hits.sort_by(|a, b| b.1.total_cmp(&a.1).then(a.0.cmp(&b.0)));
        hits.truncate(k.clamp(1, 1000));
        Ok(VectorSearch {
            hits,
            stale: stale as usize,
        })
    }

    /// Re-embeds every vector whose model id differs from `emb`'s, from its stored text.
    /// Returns how many were re-embedded.
    pub fn reembed_stale(&self, tenant: &str, emb: &dyn Embedder) -> Result<usize, StoreError> {
        validate_tenant(tenant)?;
        let mid = emb.model_id();
        let stale: Vec<(String, String)> = {
            let conn = self.lock();
            let mut st = conn.prepare(
                "SELECT key, text FROM nx_vectors WHERE tenant = ?1 AND model_id <> ?2 LIMIT ?3",
            )?;
            let v = st
                .query_map(params![tenant, mid, MAX_VECTOR_SCAN as i64], |r| {
                    Ok((r.get(0)?, r.get(1)?))
                })?
                .collect::<Result<_, _>>()?;
            v
        };
        for (key, text) in &stale {
            self.put_vector(tenant, key, emb, text)?;
        }
        Ok(stale.len())
    }
}
