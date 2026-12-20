// =============================================================================
// File: crates/nexus-runtime/src/fourth_mode_growth.rs
// @security NIST SP 800-53 SI-7 / AU-9 / AU-10 / SI-10 / SC-13 / CM-3, NIST SSDF PW.5 / PW.8,
//           OWASP ASVS L2 V5.1 / V6.2, CWE-20 / CWE-89 / CWE-345 / CWE-347 / CWE-362 / CWE-400 / CWE-682
// Purpose: Fourth Model Mode Domain IV (self-growing and self-training models), built 2026-12-07 by the
//          thread "Build fourth-mode new backbones and model growth". Opt-in only: nothing in the default
//          runtime calls this module. It adds the ledger, curriculum, growth, pruning, optimizer-state and
//          audit pieces of CAP-124..CAP-160 that were not yet built (CAT, mitosis, null-space grafting,
//          verifier gate, Tokenizer-NX ids, multi-generation rollback and Fisher merging already live in
//          nexus-ollama/src/safetensors_nx.rs and fourth_mode.rs / fourth_mode_domains.rs).
// Scope:   unit scale, CPU, in-process. It does not run a background trainer; any future trainer must
//          also honour growth_limits.rs (owner rule 2026-11-30: parameter AND storage caps).
// Inputs:  caller-supplied rows, vectors, rules and SQLite paths (validated; SQL is parameterised).
// Outputs: ledgers, masks, certificates, chosen indices. Files only where a caller passes a path.
// Security controls:
//   - SECURITY: every SQL statement uses bound parameters, never string-built SQL (CWE-89).
//   - SECURITY: content addressing (SHA-256) and hash chains detect tampering (CWE-345, NIST SI-7).
//   - SECURITY: Ed25519 (ring) signatures for the evolution certificate (CWE-347, NIST SC-13, AU-10).
//   - SECURITY: explicit size/byte caps on ledgers, rules and trainers (CWE-400).
//   - SECURITY: fail-closed gates: unverified feedback, incompatible licences, tampered canaries and
//     writes to immutable cells are refused (NIST SI-10, CM-3).
// Dependencies: rusqlite (already in this crate, bundled SQLite), ring, sha2, hex, serde. No new crates.
// =============================================================================

use crate::error::{Result, RuntimeError};
use crate::fourth_mode_backbones::{dot, matvec, seeded_vec, TernaryMatrix};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};

fn bad(msg: impl Into<String>) -> RuntimeError {
    RuntimeError::InvalidInput(msg.into())
}
fn sec(msg: impl Into<String>) -> RuntimeError {
    RuntimeError::Security(msg.into())
}

/// SHA-256 hex of domain-separated parts.
pub fn sha_hex(tag: &str, parts: &[&[u8]]) -> String {
    let mut h = Sha256::new();
    h.update(tag.as_bytes());
    for p in parts {
        h.update((p.len() as u64).to_le_bytes());
        h.update(p);
    }
    hex::encode(h.finalize())
}

/// Largest ledger accepted (rows).
pub const MAX_LEDGER_ROWS: usize = 1_000_000;

// =============================================================================
// CAP-124 content-addressed, hash-chained .nxdataset ledger persisted in SQLite
// CAP-159 cross-modal rows (vision ROI, audio span, UI action)
// =============================================================================

/// Modality payload of a ledger row (CAP-159). Media bytes are referenced by SHA-256, never inlined.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum RowModality {
    Text,
    VisionRoi {
        image_sha256: String,
        width: u32,
        height: u32,
        x: u32,
        y: u32,
        w: u32,
        h: u32,
    },
    AudioSpan {
        audio_sha256: String,
        duration_ms: u64,
        start_ms: u64,
        end_ms: u64,
    },
    UiAction {
        screen_sha256: String,
        action: String,
        target: String,
    },
}

impl RowModality {
    /// Validates geometry/timing and digest format (fail closed, CWE-20).
    pub fn validate(&self) -> Result<()> {
        let hexok = |s: &str| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit());
        match self {
            RowModality::Text => Ok(()),
            RowModality::VisionRoi {
                image_sha256,
                width,
                height,
                x,
                y,
                w,
                h,
            } => {
                if !hexok(image_sha256)
                    || *w == 0
                    || *h == 0
                    || x.checked_add(*w).is_none_or(|e| e > *width)
                    || y.checked_add(*h).is_none_or(|e| e > *height)
                {
                    return Err(bad("vision ROI outside image or bad digest"));
                }
                Ok(())
            }
            RowModality::AudioSpan {
                audio_sha256,
                duration_ms,
                start_ms,
                end_ms,
            } => {
                if !hexok(audio_sha256) || start_ms >= end_ms || end_ms > duration_ms {
                    return Err(bad("audio span outside clip or bad digest"));
                }
                Ok(())
            }
            RowModality::UiAction {
                screen_sha256,
                action,
                target,
            } => {
                const ACTIONS: [&str; 4] = ["click", "type", "scroll", "key"];
                if !hexok(screen_sha256)
                    || !ACTIONS.contains(&action.as_str())
                    || target.is_empty()
                    || target.len() > 256
                {
                    return Err(bad("ui action: unknown action, empty target or bad digest"));
                }
                Ok(())
            }
        }
    }
}

/// One verified trajectory row.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LedgerRow {
    pub input_state_hash: String,
    pub action_trace: Vec<String>,
    pub verifier_proof_hash: String,
    pub reward_score: f32,
    pub domain_tags: Vec<String>,
    pub modality: RowModality,
    pub spdx_license: String,
    /// Filled by the ledger: id of the previous head (`""` for the first row).
    pub merkle_parent: String,
    /// Filled by the ledger: SHA-256 of the canonical row content (including the parent).
    pub row_id: String,
}

impl LedgerRow {
    pub fn new(input: &str, trace: &[&str], proof: &str, reward: f32, tags: &[&str]) -> Self {
        Self {
            input_state_hash: sha_hex("NX-INPUT", &[input.as_bytes()]),
            action_trace: trace.iter().map(|s| s.to_string()).collect(),
            verifier_proof_hash: proof.to_string(),
            reward_score: reward,
            domain_tags: tags.iter().map(|s| s.to_string()).collect(),
            modality: RowModality::Text,
            spdx_license: "MIT".into(),
            merkle_parent: String::new(),
            row_id: String::new(),
        }
    }
    fn content_id(&self) -> Result<String> {
        let mut c = self.clone();
        c.row_id.clear();
        Ok(sha_hex("NX-NXDATASET-ROW-V2", &[&serde_json::to_vec(&c)?]))
    }
}

/// Content-addressed, append-only ledger. Each row's id hashes its content and its parent id, so any
/// edit, deletion or re-ordering breaks [`ContentLedger::verify_chain`].
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ContentLedger {
    pub rows: Vec<LedgerRow>,
}

impl ContentLedger {
    pub fn head(&self) -> String {
        self.rows
            .last()
            .map(|r| r.row_id.clone())
            .unwrap_or_default()
    }

    /// Appends a row that passed the deterministic verifier (proof hash must be 64 hex chars).
    /// Duplicate content (same id) is refused.
    pub fn append(&mut self, mut row: LedgerRow) -> Result<String> {
        if self.rows.len() >= MAX_LEDGER_ROWS {
            return Err(bad("ledger full"));
        }
        if row.verifier_proof_hash.len() != 64
            || !row
                .verifier_proof_hash
                .bytes()
                .all(|b| b.is_ascii_hexdigit())
        {
            return Err(sec("ledger: missing or malformed verifier proof hash"));
        }
        if !row.reward_score.is_finite() || row.action_trace.len() > 4096 {
            return Err(bad("ledger: bad reward or trace too long"));
        }
        row.modality.validate()?;
        row.merkle_parent = self.head();
        row.row_id = row.content_id()?;
        if self.rows.iter().any(|r| r.row_id == row.row_id) {
            return Err(bad("ledger: duplicate row"));
        }
        let id = row.row_id.clone();
        self.rows.push(row);
        Ok(id)
    }

    /// Recomputes every id and parent link.
    pub fn verify_chain(&self) -> Result<()> {
        let mut parent = String::new();
        for (i, r) in self.rows.iter().enumerate() {
            if r.merkle_parent != parent || r.content_id()? != r.row_id {
                return Err(sec(format!("ledger chain broken at row {i}")));
            }
            parent = r.row_id.clone();
        }
        Ok(())
    }

    /// Persists to SQLite (parameterised statements only).
    pub fn save_sqlite(&self, path: &std::path::Path) -> Result<()> {
        let conn = rusqlite::Connection::open(path).map_err(|e| bad(format!("sqlite: {e}")))?;
        conn.execute_batch("CREATE TABLE IF NOT EXISTS nxdataset (seq INTEGER PRIMARY KEY, row_id TEXT UNIQUE NOT NULL, body TEXT NOT NULL)")
            .map_err(|e| bad(format!("sqlite: {e}")))?;
        for (i, r) in self.rows.iter().enumerate() {
            // SECURITY: bound parameters (CWE-89).
            conn.execute(
                "INSERT OR IGNORE INTO nxdataset (seq, row_id, body) VALUES (?1, ?2, ?3)",
                rusqlite::params![i as i64, r.row_id, serde_json::to_string(r)?],
            )
            .map_err(|e| bad(format!("sqlite: {e}")))?;
        }
        Ok(())
    }

    /// Loads from SQLite and verifies the chain before returning (fail closed).
    pub fn load_sqlite(path: &std::path::Path) -> Result<Self> {
        let conn =
            rusqlite::Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
                .map_err(|e| bad(format!("sqlite: {e}")))?;
        let mut st = conn
            .prepare("SELECT body FROM nxdataset ORDER BY seq")
            .map_err(|e| bad(format!("sqlite: {e}")))?;
        let rows = st
            .query_map([], |r| r.get::<_, String>(0))
            .map_err(|e| bad(format!("sqlite: {e}")))?
            .take(MAX_LEDGER_ROWS + 1)
            .map(|b| {
                b.map_err(|e| bad(format!("sqlite: {e}")))
                    .and_then(|s| serde_json::from_str::<LedgerRow>(&s).map_err(Into::into))
            })
            .collect::<Result<Vec<_>>>()?;
        let l = Self { rows };
        l.verify_chain()?;
        Ok(l)
    }
}

// =============================================================================
// CAP-126 hard-negative / near-miss contrastive pairs
// CAP-127 curriculum difficulty scoring + exact and near-duplicate removal
// =============================================================================

/// One attempt at a problem.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Attempt {
    pub problem_hash: String,
    pub text: String,
    pub passed: bool,
}

/// DPO/ORPO pair (chosen = verifier-passed, rejected = verifier-failed) for the same problem.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ContrastivePair {
    pub problem_hash: String,
    pub chosen: String,
    pub rejected: String,
    /// Normalised edit distance; small = near miss (the most informative negative).
    pub distance: f32,
}

/// Levenshtein distance over chars (bounded to 4096 chars per side, CWE-400).
pub fn edit_distance(a: &str, b: &str) -> usize {
    let a: Vec<char> = a.chars().take(4096).collect();
    let b: Vec<char> = b.chars().take(4096).collect();
    let mut prev: Vec<usize> = (0..=b.len()).collect();
    for i in 1..=a.len() {
        let mut cur = vec![i; b.len() + 1];
        for j in 1..=b.len() {
            cur[j] = (prev[j] + 1)
                .min(cur[j - 1] + 1)
                .min(prev[j - 1] + usize::from(a[i - 1] != b[j - 1]));
        }
        prev = cur;
    }
    prev[b.len()]
}

/// Pairs every failed attempt with the closest passing attempt of the same problem; keeps pairs whose
/// normalised distance is `<= max_distance` (hard negatives), sorted nearest first.
pub fn build_contrastive_pairs(attempts: &[Attempt], max_distance: f32) -> Vec<ContrastivePair> {
    let mut out = Vec::new();
    for neg in attempts.iter().filter(|a| !a.passed) {
        let best = attempts
            .iter()
            .filter(|p| p.passed && p.problem_hash == neg.problem_hash)
            .map(|p| {
                (
                    edit_distance(&p.text, &neg.text) as f32
                        / p.text.chars().count().max(neg.text.chars().count()).max(1) as f32,
                    p,
                )
            })
            .min_by(|a, b| a.0.partial_cmp(&b.0).unwrap_or(std::cmp::Ordering::Equal));
        if let Some((d, p)) = best {
            if d <= max_distance {
                out.push(ContrastivePair {
                    problem_hash: neg.problem_hash.clone(),
                    chosen: p.text.clone(),
                    rejected: neg.text.clone(),
                    distance: d,
                });
            }
        }
    }
    out.sort_by(|a, b| {
        a.distance
            .partial_cmp(&b.distance)
            .unwrap_or(std::cmp::Ordering::Equal)
    });
    out
}

/// Curriculum item.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CurriculumItem {
    pub text: String,
    pub attempts: u32,
    pub failures: u32,
}

/// Difficulty in `[0, 1]`: `0.6 * failure rate + 0.4 * min(1, ln(1 + tokens) / ln(1 + 2048))`.
pub fn difficulty(item: &CurriculumItem) -> f32 {
    let fr = if item.attempts == 0 {
        0.5
    } else {
        item.failures.min(item.attempts) as f32 / item.attempts as f32
    };
    let toks = item.text.split_whitespace().count() as f32;
    0.6 * fr + 0.4 * ((1.0 + toks).ln() / (1.0 + 2048f32).ln()).min(1.0)
}

fn shingles(s: &str) -> BTreeSet<String> {
    let w: Vec<String> = s
        .to_lowercase()
        .split_whitespace()
        .map(|x| x.to_string())
        .collect();
    if w.len() < 3 {
        return [w.join(" ")].into_iter().collect();
    }
    w.windows(3).map(|x| x.join(" ")).collect()
}

/// Jaccard similarity of word 3-shingles.
pub fn jaccard(a: &str, b: &str) -> f32 {
    let (x, y) = (shingles(a), shingles(b));
    let inter = x.intersection(&y).count() as f32;
    let uni = x.union(&y).count() as f32;
    if uni == 0.0 {
        1.0
    } else {
        inter / uni
    }
}

/// Removes exact duplicates (case/whitespace-normalised hash) and near-duplicates (Jaccard >=
/// `near_dup`), keeping the first occurrence, then orders easy -> hard by [`difficulty`].
pub fn build_curriculum(items: &[CurriculumItem], near_dup: f32) -> Vec<CurriculumItem> {
    let mut seen = BTreeSet::new();
    let mut kept: Vec<CurriculumItem> = Vec::new();
    for it in items.iter().take(MAX_LEDGER_ROWS) {
        let norm = it
            .text
            .to_lowercase()
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ");
        if !seen.insert(sha_hex("NX-CURRIC", &[norm.as_bytes()])) {
            continue;
        }
        if kept.iter().any(|k| jaccard(&k.text, &it.text) >= near_dup) {
            continue;
        }
        kept.push(it.clone());
    }
    kept.sort_by(|a, b| {
        difficulty(a)
            .partial_cmp(&difficulty(b))
            .unwrap_or(std::cmp::Ordering::Equal)
    });
    kept
}

// =============================================================================
// CAP-128 System-2 tool chain -> System-1 reflex cell
// =============================================================================

/// Compiles repeated, verified multi-step tool trajectories into one-step reflex entries.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ReflexCompiler {
    /// input signature -> (observed final output, times seen identically)
    pub observed: BTreeMap<String, (String, u32)>,
    pub reflexes: BTreeMap<String, String>,
    pub min_repeats: u32,
}

impl ReflexCompiler {
    pub fn new(min_repeats: u32) -> Self {
        Self {
            min_repeats: min_repeats.max(2),
            ..Default::default()
        }
    }
    /// Records a verified trajectory's input signature and final output. Compiles a reflex once the
    /// same signature produced the same output `min_repeats` times; a differing output resets it.
    pub fn observe(&mut self, signature: &str, final_output: &str, verified: bool) {
        if !verified {
            return;
        }
        let e = self
            .observed
            .entry(signature.to_string())
            .or_insert((final_output.to_string(), 0));
        if e.0 != final_output {
            *e = (final_output.to_string(), 0);
            self.reflexes.remove(signature);
        }
        e.1 += 1;
        if e.1 >= self.min_repeats {
            self.reflexes
                .insert(signature.to_string(), final_output.to_string());
        }
    }
    /// One-step answer if a reflex exists, else runs the slow chain (counting its steps).
    pub fn answer(
        &self,
        signature: &str,
        slow_chain: impl FnOnce() -> (String, usize),
    ) -> (String, usize) {
        match self.reflexes.get(signature) {
            Some(o) => (o.clone(), 1),
            None => slow_chain(),
        }
    }
}

// =============================================================================
// CAP-129 synaptic pruning / cell apoptosis
// =============================================================================

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GrownCell {
    pub id: u32,
    pub weights: Vec<f32>,
    pub activations: u64,
    pub contribution: f32,
    pub pinned: bool,
}

/// Reclaims cells that are (a) dormant: `activations * contribution < min_utility`, or (b) redundant:
/// cosine >= `dup_cos` with an earlier surviving cell. Pinned (base) cells are never reclaimed.
/// Returns reclaimed ids and bytes freed.
pub fn apoptosis(cells: &mut Vec<GrownCell>, min_utility: f32, dup_cos: f32) -> (Vec<u32>, usize) {
    let mut keep: Vec<GrownCell> = Vec::new();
    let mut gone = Vec::new();
    let mut freed = 0;
    for c in cells.drain(..) {
        let cos_dup = keep.iter().any(|k| {
            let n = (dot(&k.weights, &k.weights) * dot(&c.weights, &c.weights)).sqrt();
            k.weights.len() == c.weights.len()
                && n > 0.0
                && dot(&k.weights, &c.weights) / n >= dup_cos
        });
        let dormant = (c.activations as f32) * c.contribution < min_utility;
        if !c.pinned && (dormant || cos_dup) {
            freed += c.weights.len() * 4;
            gone.push(c.id);
        } else {
            keep.push(c);
        }
    }
    *cells = keep;
    (gone, freed)
}

// =============================================================================
// CAP-130 elastic depth growth with identity-initialised residual blocks
// =============================================================================

/// A residual MLP block `x + W2 relu(W1 x)`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ResidualBlock {
    pub d: usize,
    pub hidden: usize,
    pub w1: Vec<f32>,
    pub w2: Vec<f32>,
}

impl ResidualBlock {
    pub fn seeded(d: usize, hidden: usize, seed: u64) -> Self {
        Self {
            d,
            hidden,
            w1: seeded_vec(seed, hidden * d, 0.3),
            w2: seeded_vec(seed + 1, d * hidden, 0.3),
        }
    }
    /// New block whose output projection is zero: it is an exact identity at birth while `w1` is
    /// random so gradients can flow into it once training starts.
    pub fn identity_init(d: usize, hidden: usize, seed: u64) -> Self {
        Self {
            d,
            hidden,
            w1: seeded_vec(seed, hidden * d, 0.3),
            w2: vec![0.0; d * hidden],
        }
    }
    pub fn forward(&self, x: &[f32]) -> Result<Vec<f32>> {
        let h: Vec<f32> = matvec(&self.w1, self.hidden, self.d, x)?
            .into_iter()
            .map(|v| v.max(0.0))
            .collect();
        let y = matvec(&self.w2, self.d, self.hidden, &h)?;
        Ok(x.iter().zip(y).map(|(a, b)| a + b).collect())
    }
}

/// Inserts identity blocks at `positions` (indices into the grown stack) and returns the new stack.
pub fn insert_identity_layers(
    stack: &[ResidualBlock],
    positions: &[usize],
    seed: u64,
) -> Result<Vec<ResidualBlock>> {
    let d = stack
        .first()
        .map(|b| b.d)
        .ok_or_else(|| bad("empty stack"))?;
    let hidden = stack[0].hidden;
    let mut out = stack.to_vec();
    let mut ps = positions.to_vec();
    ps.sort_unstable();
    for (k, p) in ps.into_iter().enumerate() {
        if p > out.len() || out.len() >= 1024 {
            return Err(bad("insert position out of range or stack too deep"));
        }
        out.insert(p, ResidualBlock::identity_init(d, hidden, seed + k as u64));
    }
    Ok(out)
}

pub fn run_stack(stack: &[ResidualBlock], x: &[f32]) -> Result<Vec<f32>> {
    stack.iter().try_fold(x.to_vec(), |h, b| b.forward(&h))
}

// =============================================================================
// CAP-132 continual anchor subspace alignment (orthogonal Procrustes)
// =============================================================================

/// Inverts a small square matrix (Gauss-Jordan with partial pivoting, f64).
pub fn invert(a: &[f64], n: usize) -> Result<Vec<f64>> {
    if a.len() != n * n || n == 0 || n > 512 {
        return Err(bad("invert: shape"));
    }
    let mut m = a.to_vec();
    let mut inv: Vec<f64> = (0..n * n)
        .map(|x| if x / n == x % n { 1.0 } else { 0.0 })
        .collect();
    for col in 0..n {
        let piv = (col..n)
            .max_by(|x, y| {
                m[x * n + col]
                    .abs()
                    .partial_cmp(&m[y * n + col].abs())
                    .unwrap_or(std::cmp::Ordering::Equal)
            })
            .unwrap_or(col);
        if m[piv * n + col].abs() < 1e-12 {
            return Err(bad("invert: singular matrix"));
        }
        for c in 0..n {
            m.swap(col * n + c, piv * n + c);
            inv.swap(col * n + c, piv * n + c);
        }
        let p = m[col * n + col];
        for c in 0..n {
            m[col * n + c] /= p;
            inv[col * n + c] /= p;
        }
        for r in 0..n {
            if r != col {
                let f = m[r * n + col];
                if f != 0.0 {
                    for c in 0..n {
                        m[r * n + c] -= f * m[col * n + c];
                        inv[r * n + c] -= f * inv[col * n + c];
                    }
                }
            }
        }
    }
    Ok(inv)
}

/// Orthogonal `R` (`d x d`) minimising `||new R - old||_F` over anchor rows (each `d` wide):
/// `R = polar(new^T old)`, computed by the Newton iteration `X <- (X + X^-T) / 2`.
/// Applying `R` to the new generation's latents keeps them in the old generation's anchor space.
pub fn procrustes_align(new_anchors: &[Vec<f32>], old_anchors: &[Vec<f32>]) -> Result<Vec<f32>> {
    let d = new_anchors
        .first()
        .map(|v| v.len())
        .ok_or_else(|| bad("no anchors"))?;
    if d == 0
        || d > 512
        || new_anchors.len() != old_anchors.len()
        || new_anchors.iter().chain(old_anchors).any(|v| v.len() != d)
    {
        return Err(bad("procrustes: shapes"));
    }
    let mut x = vec![0.0f64; d * d];
    for (a, b) in new_anchors.iter().zip(old_anchors) {
        for i in 0..d {
            for j in 0..d {
                x[i * d + j] += a[i] as f64 * b[j] as f64;
            }
        }
    }
    let norm = x.iter().map(|v| v * v).sum::<f64>().sqrt().max(1e-30);
    x.iter_mut().for_each(|v| *v /= norm);
    for _ in 0..100 {
        let inv = invert(&x, d)?;
        let mut next = vec![0.0; d * d];
        let mut delta = 0.0;
        for i in 0..d {
            for j in 0..d {
                next[i * d + j] = 0.5 * (x[i * d + j] + inv[j * d + i]);
                delta += (next[i * d + j] - x[i * d + j]).abs();
            }
        }
        x = next;
        if delta < 1e-12 {
            break;
        }
    }
    Ok(x.into_iter().map(|v| v as f32).collect())
}

/// Row vector times matrix: `v R`.
pub fn vec_mat(v: &[f32], r: &[f32], d: usize) -> Vec<f32> {
    (0..d)
        .map(|j| (0..d).map(|i| v[i] * r[i * d + j]).sum())
        .collect()
}

// =============================================================================
// CAP-133 SEG 5 canary suite gate before promotion
// =============================================================================

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CanarySuite {
    pub prompts: Vec<(String, String)>,
    /// SHA-256 over the canonical prompt list, sealed when the package was built.
    pub sealed_sha256: String,
    pub baseline_pass_rate: f32,
}

impl CanarySuite {
    pub fn seal(prompts: Vec<(String, String)>, baseline_pass_rate: f32) -> Result<Self> {
        if prompts.is_empty() || prompts.len() > 4096 || !(0.0..=1.0).contains(&baseline_pass_rate)
        {
            return Err(bad("canary: 1..=4096 prompts, baseline in [0,1]"));
        }
        let h = sha_hex("NX-SEG5-CANARY", &[&serde_json::to_vec(&prompts)?]);
        Ok(Self {
            prompts,
            sealed_sha256: h,
            baseline_pass_rate,
        })
    }
    /// Runs the candidate on every canary. Refuses (Err) if the suite was altered after sealing;
    /// returns `Ok(false)` when the pass rate drops more than `tolerance` below the baseline.
    pub fn gate(
        &self,
        tolerance: f32,
        mut candidate: impl FnMut(&str) -> String,
    ) -> Result<(bool, f32)> {
        if sha_hex("NX-SEG5-CANARY", &[&serde_json::to_vec(&self.prompts)?]) != self.sealed_sha256 {
            return Err(sec("canary suite tampered"));
        }
        let pass = self
            .prompts
            .iter()
            .filter(|(p, want)| candidate(p).trim() == want.trim())
            .count();
        let rate = pass as f32 / self.prompts.len() as f32;
        Ok((rate + tolerance >= self.baseline_pass_rate, rate))
    }
}

// =============================================================================
// CAP-135 explicit rule -> weight compiler (associative key/value cell)
// =============================================================================

/// Hashed bag-of-byte-trigram feature vector of width `d`, L2-normalised.
pub fn trigram_features(text: &str, d: usize) -> Vec<f32> {
    let b = text.to_lowercase().into_bytes();
    let mut v = vec![0.0f32; d.max(1)];
    for w in b.windows(3) {
        let h = Sha256::digest(w);
        let idx = u32::from_le_bytes([h[0], h[1], h[2], h[3]]) as usize % v.len();
        v[idx] += if h[4] & 1 == 0 { 1.0 } else { -1.0 };
    }
    let n = dot(&v, &v).sqrt();
    if n > 0.0 {
        v.iter_mut().for_each(|x| *x /= n);
    }
    v
}

/// Rules compiled into a key matrix (one row per rule trigger) and value labels. Recall picks the rule
/// whose key has the highest cosine with the input, if it clears `threshold`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RuleCell {
    pub d: usize,
    pub keys: Vec<Vec<f32>>,
    pub actions: Vec<String>,
    pub threshold: f32,
}

impl RuleCell {
    /// Compiles `(trigger, action)` rules. Max 4096 rules (CWE-400).
    pub fn compile(rules: &[(&str, &str)], d: usize, threshold: f32) -> Result<Self> {
        if rules.is_empty() || rules.len() > 4096 || !(64..=65536).contains(&d) {
            return Err(bad("rules: 1..=4096 rules, d in 64..=65536"));
        }
        Ok(Self {
            d,
            keys: rules.iter().map(|(t, _)| trigram_features(t, d)).collect(),
            actions: rules.iter().map(|(_, a)| a.to_string()).collect(),
            threshold,
        })
    }
    pub fn recall(&self, input: &str) -> Option<&str> {
        let f = trigram_features(input, self.d);
        let (i, s) = self
            .keys
            .iter()
            .enumerate()
            .map(|(i, k)| (i, dot(k, &f)))
            .max_by(|a, b| a.1.partial_cmp(&b.1).unwrap_or(std::cmp::Ordering::Equal))?;
        (s >= self.threshold).then(|| self.actions[i].as_str())
    }
}

// =============================================================================
// CAP-136 prioritised episodic replay (surprise x re-use), sum-tree sampling
// =============================================================================

/// Sum tree over priorities for O(log n) proportional sampling.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ReplaySumTree {
    pub n: usize,
    pub tree: Vec<f64>,
}

impl ReplaySumTree {
    pub fn new(n: usize) -> Result<Self> {
        if n == 0 || n > MAX_LEDGER_ROWS {
            return Err(bad("replay: capacity"));
        }
        let cap = n.next_power_of_two();
        Ok(Self {
            n,
            tree: vec![0.0; 2 * cap],
        })
    }
    fn cap(&self) -> usize {
        self.tree.len() / 2
    }
    /// Priority of episode `i` = `surprise * (1 + reuse)` (clamped to `>= 0`).
    pub fn set(&mut self, i: usize, surprise: f32, reuse: u32) -> Result<()> {
        if i >= self.n || !surprise.is_finite() {
            return Err(bad("replay: index or surprise"));
        }
        let mut k = self.cap() + i;
        self.tree[k] = (surprise.max(0.0) as f64) * (1.0 + reuse as f64);
        while k > 1 {
            k /= 2;
            self.tree[k] = self.tree[2 * k] + self.tree[2 * k + 1];
        }
        Ok(())
    }
    pub fn total(&self) -> f64 {
        self.tree[1]
    }
    /// Episode whose cumulative-priority interval contains `u * total` (`u` in `[0,1)`).
    pub fn sample(&self, u: f64) -> Option<usize> {
        if self.total() <= 0.0 {
            return None;
        }
        let mut x = u.clamp(0.0, 1.0 - 1e-12) * self.total();
        let mut k = 1;
        while k < self.cap() {
            if x < self.tree[2 * k] {
                k *= 2;
            } else {
                x -= self.tree[2 * k];
                k = 2 * k + 1;
            }
        }
        Some(k - self.cap())
    }
}

// =============================================================================
// CAP-137 synthetic edge-case generator for typed signatures
// =============================================================================

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum ParamType {
    Int { min: i64, max: i64 },
    Str { max_len: usize },
    List { max_len: usize },
    Bool,
}

/// Boundary values for one parameter (deduplicated, in range).
pub fn edge_values(t: &ParamType) -> Vec<String> {
    let mut v: Vec<String> = match t {
        ParamType::Int { min, max } => {
            let mut c = vec![
                *min,
                *max,
                0,
                -1,
                1,
                min.saturating_add(1),
                max.saturating_sub(1),
            ];
            c.retain(|x| x >= min && x <= max);
            c.into_iter().map(|x| x.to_string()).collect()
        }
        ParamType::Str { max_len } => {
            let mut c = vec![
                String::new(),
                " ".into(),
                "\u{0}".into(),
                "é".into(),
                "\u{202E}x".into(),
                "'\"".into(),
            ];
            c.push("a".repeat(*max_len));
            c.retain(|s| s.chars().count() <= *max_len);
            c.into_iter().map(|s| format!("{s:?}")).collect()
        }
        ParamType::List { max_len } => {
            let mut c = vec!["[]".to_string(), "[0]".into()];
            if *max_len > 0 {
                c.push(format!("[{}]", vec!["0"; *max_len].join(",")));
            }
            if *max_len < 1 {
                c.retain(|s| s == "[]");
            }
            c
        }
        ParamType::Bool => vec!["true".into(), "false".into()],
    };
    let mut seen = BTreeSet::new();
    v.retain(|x| seen.insert(x.clone()));
    v
}

/// Pairwise (all-pairs) combinations of edge values across parameters, capped at `max_cases`.
pub fn generate_edge_cases(params: &[ParamType], max_cases: usize) -> Vec<Vec<String>> {
    let vals: Vec<Vec<String>> = params.iter().map(edge_values).collect();
    if vals.is_empty() || vals.iter().any(|v| v.is_empty()) {
        return Vec::new();
    }
    let mut cases = Vec::new();
    let mut seen = BTreeSet::new();
    // vary one parameter at a time around the first value of the others, then pair the first two
    for (pi, vs) in vals.iter().enumerate() {
        for v in vs {
            let mut c: Vec<String> = vals.iter().map(|x| x[0].clone()).collect();
            c[pi] = v.clone();
            if seen.insert(c.clone()) {
                cases.push(c);
            }
        }
    }
    if vals.len() >= 2 {
        for a in &vals[0] {
            for b in &vals[1] {
                let mut c: Vec<String> = vals.iter().map(|x| x[0].clone()).collect();
                c[0] = a.clone();
                c[1] = b.clone();
                if seen.insert(c.clone()) {
                    cases.push(c);
                }
            }
        }
    }
    cases.truncate(max_cases.min(100_000));
    cases
}

// =============================================================================
// CAP-138 memory-bounded single-cell trainer
// =============================================================================

/// Training footprint of one cell with an Adam-style optimizer: weights + grads + 2 moments (f32).
pub fn cell_train_bytes(params: usize) -> usize {
    params.saturating_mul(16)
}

/// Trains cells one at a time; refuses any cell whose footprint exceeds `budget_bytes`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BoundedCellTrainer {
    pub budget_bytes: usize,
    pub peak_bytes: usize,
}

impl BoundedCellTrainer {
    /// Least-squares SGD on a linear cell `y = W x`; returns final mean loss.
    pub fn train_cell(
        &mut self,
        w: &mut [f32],
        rows: usize,
        cols: usize,
        data: &[(Vec<f32>, Vec<f32>)],
        epochs: usize,
        lr: f32,
    ) -> Result<f32> {
        let need = cell_train_bytes(w.len());
        if need > self.budget_bytes {
            return Err(sec(format!(
                "cell needs {need} bytes > budget {}",
                self.budget_bytes
            )));
        }
        if w.len() != rows * cols || data.iter().any(|(x, y)| x.len() != cols || y.len() != rows) {
            return Err(bad("trainer: shapes"));
        }
        self.peak_bytes = self.peak_bytes.max(need);
        let mut grad = vec![0.0f32; w.len()];
        let mut loss = 0.0;
        for _ in 0..epochs.min(100_000) {
            grad.iter_mut().for_each(|g| *g = 0.0);
            loss = 0.0;
            for (x, y) in data {
                let p = matvec(w, rows, cols, x)?;
                for r in 0..rows {
                    let e = p[r] - y[r];
                    loss += e * e;
                    for c in 0..cols {
                        grad[r * cols + c] += 2.0 * e * x[c];
                    }
                }
            }
            let n = data.len().max(1) as f32;
            for (wv, g) in w.iter_mut().zip(&grad) {
                *wv -= lr * g / n;
            }
            loss /= n;
        }
        Ok(loss)
    }
}

// =============================================================================
// CAP-140 licence taint propagation
// =============================================================================

/// Derived artefact licence set = union of every source licence. `accepted` lists SPDX ids the package
/// may contain; any other id taints the derivation and it is refused.
pub fn propagate_licence_taint(sources: &[&str], accepted: &[&str]) -> Result<BTreeSet<String>> {
    let set: BTreeSet<String> = sources.iter().map(|s| s.trim().to_string()).collect();
    if set.iter().any(|s| s.is_empty() || s.len() > 64) {
        return Err(bad("licence: empty or oversized SPDX id"));
    }
    let bad_ids: Vec<&String> = set
        .iter()
        .filter(|s| !accepted.contains(&s.as_str()))
        .collect();
    if !bad_ids.is_empty() {
        return Err(sec(format!(
            "licence taint: {bad_ids:?} not in the accepted set"
        )));
    }
    Ok(set)
}

// =============================================================================
// CAP-141 router calibration without touching backbone weights
// =============================================================================

/// Linear router over frozen backbone features: scores = `W f + b` (experts x d).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DomainRouter {
    pub experts: usize,
    pub d: usize,
    pub w: Vec<f32>,
    pub b: Vec<f32>,
}

impl DomainRouter {
    pub fn new(experts: usize, d: usize) -> Self {
        Self {
            experts,
            d,
            w: vec![0.0; experts * d],
            b: vec![0.0; experts],
        }
    }
    pub fn route(&self, f: &[f32]) -> usize {
        let s: Vec<f32> = (0..self.experts)
            .map(|e| dot(&self.w[e * self.d..(e + 1) * self.d], f) + self.b[e])
            .collect();
        s.iter()
            .enumerate()
            .max_by(|a, b| a.1.partial_cmp(b.1).unwrap_or(std::cmp::Ordering::Equal))
            .map(|x| x.0)
            .unwrap_or(0)
    }
    /// Softmax cross-entropy SGD on (features, expert label). Only router parameters change.
    pub fn calibrate(
        &mut self,
        samples: &[(Vec<f32>, usize)],
        epochs: usize,
        lr: f32,
    ) -> Result<()> {
        if samples
            .iter()
            .any(|(f, l)| f.len() != self.d || *l >= self.experts)
        {
            return Err(bad("router: sample shapes"));
        }
        for _ in 0..epochs.min(100_000) {
            for (f, l) in samples {
                let s: Vec<f32> = (0..self.experts)
                    .map(|e| dot(&self.w[e * self.d..(e + 1) * self.d], f) + self.b[e])
                    .collect();
                let p = crate::fourth_mode_backbones::softmax(&s);
                for e in 0..self.experts {
                    let g = p[e] - if e == *l { 1.0 } else { 0.0 };
                    for i in 0..self.d {
                        self.w[e * self.d + i] -= lr * g * f[i];
                    }
                    self.b[e] -= lr * g;
                }
            }
        }
        Ok(())
    }
}

// =============================================================================
// CAP-143 cross-scale down-projection (teacher sweep outputs -> small student, ridge least squares)
// =============================================================================

/// Fits `W` (`dout x din`) minimising `sum ||W x - teacher(x)||^2 + ridge ||W||^2` in closed form.
pub fn distill_linear_student(
    inputs: &[Vec<f32>],
    teacher_out: &[Vec<f32>],
    ridge: f64,
) -> Result<Vec<f32>> {
    let din = inputs
        .first()
        .map(|v| v.len())
        .ok_or_else(|| bad("no inputs"))?;
    let dout = teacher_out
        .first()
        .map(|v| v.len())
        .ok_or_else(|| bad("no outputs"))?;
    if inputs.len() != teacher_out.len() || din > 512 || !(ridge >= 0.0) {
        return Err(bad("distill: shapes"));
    }
    let mut xtx = vec![0.0f64; din * din];
    let mut xty = vec![0.0f64; din * dout];
    for (x, y) in inputs.iter().zip(teacher_out) {
        for i in 0..din {
            for j in 0..din {
                xtx[i * din + j] += x[i] as f64 * x[j] as f64;
            }
            for j in 0..dout {
                xty[i * dout + j] += x[i] as f64 * y[j] as f64;
            }
        }
    }
    for i in 0..din {
        xtx[i * din + i] += ridge;
    }
    let inv = invert(&xtx, din)?;
    let mut w = vec![0.0f32; dout * din];
    for o in 0..dout {
        for i in 0..din {
            w[o * din + i] = (0..din)
                .map(|k| inv[i * din + k] * xty[k * dout + o])
                .sum::<f64>() as f32;
        }
    }
    Ok(w)
}

// =============================================================================
// CAP-144 self-healing quantisation scale re-calibration
// =============================================================================

/// Re-quantises a ternary cell from its current shadow weights when the absmean scale drifted by more
/// than `tolerance` (relative). Returns `true` if it recalibrated.
pub fn recalibrate_scale(cell: &mut TernaryMatrix, shadow: &[f32], tolerance: f32) -> Result<bool> {
    if shadow.len() != cell.codes.len() {
        return Err(bad("recalibrate: shape"));
    }
    let mean = shadow.iter().map(|v| v.abs()).sum::<f32>() / shadow.len().max(1) as f32;
    if mean <= 0.0 || ((mean - cell.scale).abs() / cell.scale.max(1e-12)) <= tolerance {
        return Ok(false);
    }
    *cell = TernaryMatrix::quantize(shadow, cell.rows, cell.cols)?;
    Ok(true)
}

// =============================================================================
// CAP-145 compositional skill algebra (task vectors)
// =============================================================================

/// Task vector `tau = theta_skill - theta_base`.
pub fn task_vector(base: &[f32], skill: &[f32]) -> Result<Vec<f32>> {
    if base.len() != skill.len() || base.is_empty() {
        return Err(bad("task vector: shapes"));
    }
    Ok(skill.iter().zip(base).map(|(s, b)| s - b).collect())
}

/// `theta = base + sum coeff_i * tau_i` (negative coefficients subtract a skill).
pub fn compose_skills(base: &[f32], taus: &[(&[f32], f32)]) -> Result<Vec<f32>> {
    let mut out = base.to_vec();
    for (t, c) in taus {
        if t.len() != base.len() || !c.is_finite() {
            return Err(bad("compose: shapes"));
        }
        for (o, v) in out.iter_mut().zip(t.iter()) {
            *o += c * v;
        }
    }
    Ok(out)
}

// =============================================================================
// CAP-146 multi-objective Pareto selection
// =============================================================================

/// Candidate scores: maximise `accuracy`, minimise `tokens` and `tool_calls`.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct Objectives {
    pub accuracy: f32,
    pub tokens: f32,
    pub tool_calls: f32,
}

/// `a` dominates `b` if no worse on every objective and strictly better on one.
pub fn dominates(a: &Objectives, b: &Objectives) -> bool {
    let ge = a.accuracy >= b.accuracy && a.tokens <= b.tokens && a.tool_calls <= b.tool_calls;
    let gt = a.accuracy > b.accuracy || a.tokens < b.tokens || a.tool_calls < b.tool_calls;
    ge && gt
}

/// Indices of the non-dominated candidates (the Pareto front), via a sort + sweep.
pub fn pareto_front(c: &[Objectives]) -> Vec<usize> {
    let mut idx: Vec<usize> = (0..c.len()).collect();
    idx.sort_by(|&a, &b| {
        c[b].accuracy
            .partial_cmp(&c[a].accuracy)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then(
                c[a].tokens
                    .partial_cmp(&c[b].tokens)
                    .unwrap_or(std::cmp::Ordering::Equal),
            )
    });
    let mut front: Vec<usize> = Vec::new();
    for i in idx {
        if !front.iter().any(|&f| dominates(&c[f], &c[i])) {
            front.retain(|&f| !dominates(&c[i], &c[f]));
            front.push(i);
        }
    }
    front.sort_unstable();
    front
}

// =============================================================================
// CAP-147 "why did the model grow?" event log  /  CAP-160 signed evolution certificate
// =============================================================================

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GrowthLogEvent {
    pub seq: u64,
    pub kind: String,
    pub cell_id: u32,
    pub parent_cell: Option<u32>,
    /// Human-readable reason with the trigger metric, e.g. "surprise 3.2 > threshold 2.0".
    pub reason: String,
    pub prev_hash: String,
    pub hash: String,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct GrowthEventLog {
    pub events: Vec<GrowthLogEvent>,
}

impl GrowthEventLog {
    fn hash_of(e: &GrowthLogEvent) -> Result<String> {
        let mut c = e.clone();
        c.hash.clear();
        Ok(sha_hex("NX-GROWTH-EVENT-V1", &[&serde_json::to_vec(&c)?]))
    }
    pub fn record(
        &mut self,
        kind: &str,
        cell_id: u32,
        parent_cell: Option<u32>,
        reason: &str,
    ) -> Result<String> {
        const KINDS: [&str; 5] = ["mitosis", "graft", "insert_layer", "apoptosis", "unlearn"];
        if !KINDS.contains(&kind)
            || reason.is_empty()
            || reason.len() > 1024
            || self.events.len() >= MAX_LEDGER_ROWS
        {
            return Err(bad(
                "growth log: unknown kind, empty/oversized reason, or log full",
            ));
        }
        let mut e = GrowthLogEvent {
            seq: self.events.len() as u64,
            kind: kind.into(),
            cell_id,
            parent_cell,
            reason: reason.into(),
            prev_hash: self
                .events
                .last()
                .map(|e| e.hash.clone())
                .unwrap_or_default(),
            hash: String::new(),
        };
        e.hash = Self::hash_of(&e)?;
        let h = e.hash.clone();
        self.events.push(e);
        Ok(h)
    }
    pub fn verify(&self) -> Result<()> {
        let mut prev = String::new();
        for (i, e) in self.events.iter().enumerate() {
            if e.seq != i as u64 || e.prev_hash != prev || Self::hash_of(e)? != e.hash {
                return Err(sec(format!("growth log tampered at event {i}")));
            }
            prev = e.hash.clone();
        }
        Ok(())
    }
    /// Answers "why does cell X exist?": the chain of growth events from the cell back to a base cell.
    pub fn explain(&self, cell: u32) -> Result<Vec<GrowthLogEvent>> {
        self.verify()?;
        let mut out = Vec::new();
        let mut cur = Some(cell);
        let mut guard = 0;
        while let Some(c) = cur {
            guard += 1;
            if guard > self.events.len() + 1 {
                return Err(sec("growth log: lineage cycle"));
            }
            match self
                .events
                .iter()
                .rev()
                .find(|e| e.cell_id == c && e.kind != "apoptosis" && e.kind != "unlearn")
            {
                Some(e) => {
                    out.push(e.clone());
                    cur = e.parent_cell;
                }
                None => cur = None,
            }
        }
        Ok(out)
    }
}

/// Ed25519-signed certificate over a growth log head (CAP-160).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EvolutionCertificate {
    pub events: usize,
    pub head_hash: String,
    pub public_key_hex: String,
    pub signature_hex: String,
}

pub fn sign_evolution(log: &GrowthEventLog, pkcs8: &[u8]) -> Result<EvolutionCertificate> {
    use ring::signature::{Ed25519KeyPair, KeyPair};
    log.verify()?;
    let kp = Ed25519KeyPair::from_pkcs8(pkcs8).map_err(|_| sec("bad Ed25519 key"))?;
    let head = log
        .events
        .last()
        .map(|e| e.hash.clone())
        .unwrap_or_default();
    let msg = format!("NEXUS-EVOLUTION-CERT-V1\n{}\n{}", log.events.len(), head);
    Ok(EvolutionCertificate {
        events: log.events.len(),
        head_hash: head,
        public_key_hex: hex::encode(kp.public_key().as_ref()),
        signature_hex: hex::encode(kp.sign(msg.as_bytes()).as_ref()),
    })
}

pub fn verify_evolution(
    log: &GrowthEventLog,
    cert: &EvolutionCertificate,
    trusted_key_hex: &str,
) -> Result<()> {
    use ring::signature::{UnparsedPublicKey, ED25519};
    log.verify()?;
    if cert.public_key_hex != trusted_key_hex {
        return Err(sec("evolution certificate: untrusted signer"));
    }
    let head = log
        .events
        .last()
        .map(|e| e.hash.clone())
        .unwrap_or_default();
    if cert.events != log.events.len() || cert.head_hash != head {
        return Err(sec("evolution certificate does not match this log"));
    }
    let msg = format!(
        "NEXUS-EVOLUTION-CERT-V1\n{}\n{}",
        cert.events, cert.head_hash
    );
    let pk = hex::decode(&cert.public_key_hex).map_err(|_| bad("hex"))?;
    let sig = hex::decode(&cert.signature_hex).map_err(|_| bad("hex"))?;
    UnparsedPublicKey::new(&ED25519, pk)
        .verify(msg.as_bytes(), &sig)
        .map_err(|_| sec("evolution certificate: bad signature"))
}

// =============================================================================
// CAP-148 exportable portable benchmark
// =============================================================================

/// Exports rows as JSONL plus a manifest line `{"nxbench":1,"rows":N,"sha256":H}` where `H` hashes the
/// row lines in order. Import re-hashes and refuses any change.
pub fn export_benchmark(rows: &[LedgerRow]) -> Result<String> {
    let lines: Vec<String> = rows
        .iter()
        .map(serde_json::to_string)
        .collect::<std::result::Result<_, _>>()?;
    let h = sha_hex(
        "NX-BENCH-V1",
        &lines.iter().map(|l| l.as_bytes()).collect::<Vec<_>>(),
    );
    let manifest = serde_json::json!({"nxbench": 1, "rows": rows.len(), "sha256": h});
    Ok(format!("{}\n{}\n", manifest, lines.join("\n")))
}

pub fn import_benchmark(text: &str) -> Result<Vec<LedgerRow>> {
    if text.len() > 256 << 20 {
        return Err(bad("benchmark too large"));
    }
    let mut it = text.lines();
    let manifest: serde_json::Value =
        serde_json::from_str(it.next().ok_or_else(|| bad("empty benchmark"))?)?;
    let lines: Vec<&str> = it.filter(|l| !l.is_empty()).collect();
    let h = sha_hex(
        "NX-BENCH-V1",
        &lines.iter().map(|l| l.as_bytes()).collect::<Vec<_>>(),
    );
    if manifest["nxbench"] != 1
        || manifest["rows"] != lines.len()
        || manifest["sha256"] != h.as_str()
    {
        return Err(sec("benchmark manifest does not match its rows"));
    }
    lines
        .iter()
        .map(|l| serde_json::from_str(l).map_err(Into::into))
        .collect()
}

// =============================================================================
// CAP-149 temporal knowledge partitioning
// =============================================================================

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum CellTier {
    /// Immutable core logic: never overwritten in place.
    Core,
    /// Ephemeral API/version knowledge with an expiry (unix seconds).
    Ephemeral {
        api_version: String,
        expires_at: u64,
    },
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct TemporalCellStore {
    pub cells: BTreeMap<String, (CellTier, String)>,
}

impl TemporalCellStore {
    /// Writes a cell; refuses to overwrite a Core cell (CM-3 change control).
    pub fn put(&mut self, key: &str, tier: CellTier, value: &str) -> Result<()> {
        if let Some((CellTier::Core, _)) = self.cells.get(key) {
            return Err(sec(format!("cell {key} is immutable core knowledge")));
        }
        self.cells
            .insert(key.to_string(), (tier, value.to_string()));
        Ok(())
    }
    /// Evicts expired ephemeral cells at time `now`; returns evicted keys.
    pub fn expire(&mut self, now: u64) -> Vec<String> {
        let gone: Vec<String> = self.cells.iter().filter(|(_, (t, _))| matches!(t, CellTier::Ephemeral { expires_at, .. } if *expires_at <= now)).map(|(k, _)| k.clone()).collect();
        for k in &gone {
            self.cells.remove(k);
        }
        gone
    }
}

// =============================================================================
// CAP-150 zero-downtime atomic double-buffered promotion
// =============================================================================

/// Readers take an `Arc` snapshot of the live generation; a writer prepares the next generation off to
/// the side and swaps the pointer in one step. A reader therefore sees either the old or the new
/// generation, never a mix (CWE-362).
#[derive(Debug)]
pub struct DoubleBuffer<T> {
    live: Mutex<Arc<T>>,
    generation: Mutex<u64>,
}

impl<T> DoubleBuffer<T> {
    pub fn new(v: T) -> Self {
        Self {
            live: Mutex::new(Arc::new(v)),
            generation: Mutex::new(0),
        }
    }
    pub fn read(&self) -> Arc<T> {
        self.live
            .lock()
            .map(|g| g.clone())
            .unwrap_or_else(|p| p.into_inner().clone())
    }
    /// Builds the next generation with `f` (outside the lock), then promotes it atomically.
    pub fn promote(&self, f: impl FnOnce(&T) -> T) -> u64 {
        let cur = self.read();
        let next = Arc::new(f(&cur));
        let mut g = self.generation.lock().unwrap_or_else(|p| p.into_inner());
        *self.live.lock().unwrap_or_else(|p| p.into_inner()) = next;
        *g += 1;
        *g
    }
}

// =============================================================================
// CAP-151 sparse gradient checksums + Byzantine-robust aggregation
// =============================================================================

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SparseGradient {
    pub worker: String,
    pub indices: Vec<u32>,
    pub values: Vec<f32>,
    pub sha256: String,
}

impl SparseGradient {
    pub fn new(worker: &str, indices: Vec<u32>, values: Vec<f32>) -> Self {
        let mut g = Self {
            worker: worker.into(),
            indices,
            values,
            sha256: String::new(),
        };
        g.sha256 = g.digest();
        g
    }
    fn digest(&self) -> String {
        let idx: Vec<u8> = self.indices.iter().flat_map(|i| i.to_le_bytes()).collect();
        let val: Vec<u8> = self.values.iter().flat_map(|v| v.to_le_bytes()).collect();
        sha_hex("NX-SPARSE-GRAD-V1", &[self.worker.as_bytes(), &idx, &val])
    }
}

/// Aggregation result: coordinate-wise median of the accepted gradients and the workers rejected for a
/// bad checksum or for being an outlier (L2 distance to the median > `k` x median distance).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RobustAggregate {
    pub update: Vec<f32>,
    pub rejected: Vec<String>,
}

pub fn aggregate_byzantine_robust(
    grads: &[SparseGradient],
    dim: usize,
    k: f32,
) -> Result<RobustAggregate> {
    if dim == 0 || dim > 1 << 24 || grads.is_empty() {
        return Err(bad("aggregate: dim or no gradients"));
    }
    let mut rejected = Vec::new();
    let mut dense = Vec::new();
    for g in grads {
        if g.digest() != g.sha256
            || g.indices.len() != g.values.len()
            || g.indices.iter().any(|i| *i as usize >= dim)
            || g.values.iter().any(|v| !v.is_finite())
        {
            rejected.push(g.worker.clone());
            continue;
        }
        let mut d = vec![0.0f32; dim];
        for (i, v) in g.indices.iter().zip(&g.values) {
            d[*i as usize] += v;
        }
        dense.push((g.worker.clone(), d));
    }
    if dense.is_empty() {
        return Err(sec("aggregate: every gradient failed its checksum"));
    }
    let median = |cols: &[&Vec<f32>]| -> Vec<f32> {
        (0..dim)
            .map(|i| {
                let mut c: Vec<f32> = cols.iter().map(|d| d[i]).collect();
                c.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
                let n = c.len();
                if n % 2 == 1 {
                    c[n / 2]
                } else {
                    0.5 * (c[n / 2 - 1] + c[n / 2])
                }
            })
            .collect()
    };
    let all: Vec<&Vec<f32>> = dense.iter().map(|d| &d.1).collect();
    let med = median(&all);
    let dist: Vec<f32> = dense
        .iter()
        .map(|(_, d)| {
            d.iter()
                .zip(&med)
                .map(|(a, b)| (a - b) * (a - b))
                .sum::<f32>()
                .sqrt()
        })
        .collect();
    let mut sd = dist.clone();
    sd.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let md = sd[sd.len() / 2].max(1e-6);
    let mut keep = Vec::new();
    for ((w, d), di) in dense.iter().zip(&dist) {
        if *di > k * md {
            rejected.push(w.clone());
        } else {
            keep.push(d);
        }
    }
    Ok(RobustAggregate {
        update: median(&keep),
        rejected,
    })
}

// =============================================================================
// CAP-152 failure-pattern immunisation (negative router guards)
// CAP-153 thumbs-up / correction -> dataset (verifier or signed-off human only)
// CAP-154 hierarchical skill inheritance
// =============================================================================

/// Negative guard: (input feature, expert) pairs that failed before. Routing to a guarded expert for a
/// similar input (cosine >= threshold) is refused and the next-best expert is used.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ImmunityGuards {
    pub guards: Vec<(Vec<f32>, usize)>,
    pub threshold: f32,
}

impl ImmunityGuards {
    pub fn immunize(&mut self, features: &[f32], expert: usize) {
        if self.guards.len() < 100_000 {
            self.guards.push((features.to_vec(), expert));
        }
    }
    fn blocked(&self, f: &[f32], e: usize) -> bool {
        self.guards.iter().any(|(g, ge)| {
            let n = (dot(g, g) * dot(f, f)).sqrt();
            *ge == e && g.len() == f.len() && n > 0.0 && dot(g, f) / n >= self.threshold
        })
    }
    /// Picks the highest-scoring expert that is not blocked for this input; `None` if all are.
    pub fn route(&self, f: &[f32], scores: &[f32]) -> Option<usize> {
        let mut order: Vec<usize> = (0..scores.len()).collect();
        order.sort_by(|a, b| {
            scores[*b]
                .partial_cmp(&scores[*a])
                .unwrap_or(std::cmp::Ordering::Equal)
        });
        order.into_iter().find(|e| !self.blocked(f, *e))
    }
}

/// User feedback on an answer.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum Feedback {
    ThumbsUp,
    Correction(String),
}

/// Turns feedback into dataset material. A thumbs-up enters the ledger only with a verifier proof or an
/// explicit human sign-off id; a correction becomes a DPO pair (original = rejected).
pub fn feedback_to_dataset(
    ledger: &mut ContentLedger,
    pairs: &mut Vec<ContrastivePair>,
    prompt: &str,
    answer: &str,
    fb: Feedback,
    verifier_proof: Option<&str>,
    human_signoff: Option<&str>,
) -> Result<()> {
    let proof = match (verifier_proof, human_signoff) {
        (Some(p), _) => p.to_string(),
        (None, Some(h)) if !h.trim().is_empty() && h.len() <= 128 => sha_hex(
            "NX-HUMAN-SIGNOFF",
            &[h.as_bytes(), prompt.as_bytes(), answer.as_bytes()],
        ),
        _ => return Err(sec("feedback needs a verifier proof or a human sign-off")),
    };
    match fb {
        Feedback::ThumbsUp => {
            ledger.append(LedgerRow::new(
                prompt,
                &[answer],
                &proof,
                1.0,
                &["feedback"],
            ))?;
        }
        Feedback::Correction(fixed) => {
            if fixed.trim().is_empty() || fixed == answer {
                return Err(bad("correction must change the answer"));
            }
            ledger.append(LedgerRow::new(
                prompt,
                &[&fixed],
                &proof,
                1.0,
                &["feedback", "correction"],
            ))?;
            pairs.push(ContrastivePair {
                problem_hash: sha_hex("NX-INPUT", &[prompt.as_bytes()]),
                chosen: fixed.clone(),
                rejected: answer.to_string(),
                distance: edit_distance(answer, &fixed) as f32
                    / answer.len().max(fixed.len()).max(1) as f32,
            });
        }
    }
    Ok(())
}

/// Skill layer levels, most general first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum SkillLevel {
    Global,
    Organization,
    Project,
    Session,
}

/// Layered skill settings. Resolution: most specific level wins, unless a more general level LOCKED
/// the key, in which case lower levels cannot override it.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct SkillInheritance {
    pub layers: BTreeMap<SkillLevel, BTreeMap<String, (String, bool)>>,
}

impl SkillInheritance {
    pub fn set(&mut self, level: SkillLevel, key: &str, value: &str, locked: bool) -> Result<()> {
        for (l, m) in &self.layers {
            if *l < level && m.get(key).is_some_and(|v| v.1) {
                return Err(sec(format!("{key} is locked at {l:?}")));
            }
        }
        self.layers
            .entry(level)
            .or_default()
            .insert(key.into(), (value.into(), locked));
        Ok(())
    }
    pub fn resolve(&self, key: &str) -> Option<(SkillLevel, String)> {
        for (l, m) in &self.layers {
            if let Some((v, true)) = m.get(key) {
                return Some((*l, v.clone()));
            }
        }
        self.layers
            .iter()
            .rev()
            .find_map(|(l, m)| m.get(key).map(|v| (*l, v.0.clone())))
    }
}

// =============================================================================
// CAP-156 compact optimizer states: blockwise 4-bit AdamW and ternary-momentum Lion
// =============================================================================

/// Blockwise absmax 4-bit quantisation (codes -7..=7, one f32 scale per 64 values).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Q4Block {
    pub codes: Vec<i8>,
    pub scales: Vec<f32>,
    pub len: usize,
}

impl Q4Block {
    pub fn quantize(v: &[f32]) -> Self {
        let mut codes = Vec::with_capacity(v.len());
        let mut scales = Vec::new();
        for ch in v.chunks(64) {
            let m = ch.iter().fold(0.0f32, |a, x| a.max(x.abs()));
            let s = if m > 0.0 { m / 7.0 } else { 1.0 };
            scales.push(s);
            codes.extend(ch.iter().map(|x| (x / s).round().clamp(-7.0, 7.0) as i8));
        }
        Self {
            codes,
            scales,
            len: v.len(),
        }
    }
    pub fn dequantize(&self) -> Vec<f32> {
        self.codes
            .iter()
            .enumerate()
            .map(|(i, c)| *c as f32 * self.scales[i / 64])
            .collect()
    }
    /// Packed bytes: two 4-bit codes per byte plus scales.
    pub fn bytes(&self) -> usize {
        self.len.div_ceil(2) + self.scales.len() * 4
    }
}

/// AdamW whose first moment is stored blockwise 4-bit and whose second moment is stored as 4-bit codes
/// of `sqrt(v)` (keeps small values representable).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Adam4Bit {
    pub m: Q4Block,
    pub sqrt_v: Q4Block,
    pub t: u32,
    pub lr: f32,
    pub b1: f32,
    pub b2: f32,
    pub wd: f32,
}

impl Adam4Bit {
    pub fn new(n: usize, lr: f32) -> Self {
        Self {
            m: Q4Block::quantize(&vec![0.0; n]),
            sqrt_v: Q4Block::quantize(&vec![0.0; n]),
            t: 0,
            lr,
            b1: 0.9,
            b2: 0.999,
            wd: 0.0,
        }
    }
    pub fn step(&mut self, w: &mut [f32], g: &[f32]) -> Result<()> {
        if w.len() != g.len() || w.len() != self.m.len {
            return Err(bad("adam4: shapes"));
        }
        self.t += 1;
        let mut m = self.m.dequantize();
        let sv = self.sqrt_v.dequantize();
        let mut v: Vec<f32> = sv.iter().map(|s| s * s).collect();
        let (bc1, bc2) = (
            1.0 - self.b1.powi(self.t as i32),
            1.0 - self.b2.powi(self.t as i32),
        );
        for i in 0..w.len() {
            m[i] = self.b1 * m[i] + (1.0 - self.b1) * g[i];
            v[i] = self.b2 * v[i] + (1.0 - self.b2) * g[i] * g[i];
            w[i] -= self.lr * ((m[i] / bc1) / ((v[i] / bc2).sqrt() + 1e-8) + self.wd * w[i]);
        }
        self.m = Q4Block::quantize(&m);
        self.sqrt_v = Q4Block::quantize(&v.iter().map(|x| x.sqrt()).collect::<Vec<_>>());
        Ok(())
    }
}

/// Lion with its momentum stored as ternary codes + one scale (1.58 bits per value).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LionTernary {
    pub m_codes: Vec<i8>,
    pub m_scale: f32,
    pub lr: f32,
    pub b1: f32,
    pub b2: f32,
}

impl LionTernary {
    pub fn new(n: usize, lr: f32) -> Self {
        Self {
            m_codes: vec![0; n],
            m_scale: 1.0,
            lr,
            b1: 0.9,
            b2: 0.99,
        }
    }
    pub fn step(&mut self, w: &mut [f32], g: &[f32]) -> Result<()> {
        if w.len() != g.len() || w.len() != self.m_codes.len() {
            return Err(bad("lion: shapes"));
        }
        let m: Vec<f32> = self
            .m_codes
            .iter()
            .map(|c| *c as f32 * self.m_scale)
            .collect();
        for i in 0..w.len() {
            let u = (self.b1 * m[i] + (1.0 - self.b1) * g[i]).signum();
            w[i] -= self.lr * if u.is_finite() { u } else { 0.0 };
        }
        let nm: Vec<f32> = m
            .iter()
            .zip(g)
            .map(|(a, b)| self.b2 * a + (1.0 - self.b2) * b)
            .collect();
        let mean = nm.iter().map(|x| x.abs()).sum::<f32>() / nm.len().max(1) as f32;
        self.m_scale = if mean > 0.0 { mean } else { 1.0 };
        self.m_codes = nm
            .iter()
            .map(|x| (x / self.m_scale).round().clamp(-1.0, 1.0) as i8)
            .collect();
        Ok(())
    }
    pub fn state_bytes(&self) -> usize {
        self.m_codes.len().div_ceil(4) + 4
    }
}

// =============================================================================
// CAP-157 ablation / attribution of dataset rows (exact leave-one-out for ridge regression)
// =============================================================================

/// Ridge regression weights for rows `(x_i, y_i)`.
pub fn ridge_fit(xs: &[Vec<f32>], ys: &[f32], lambda: f64) -> Result<Vec<f64>> {
    let d = xs.first().map(|x| x.len()).ok_or_else(|| bad("no rows"))?;
    if xs.len() != ys.len() || d > 256 {
        return Err(bad("ridge: shapes"));
    }
    let mut a = vec![0.0f64; d * d];
    let mut b = vec![0.0f64; d];
    for (x, y) in xs.iter().zip(ys) {
        for i in 0..d {
            for j in 0..d {
                a[i * d + j] += x[i] as f64 * x[j] as f64;
            }
            b[i] += x[i] as f64 * *y as f64;
        }
    }
    for i in 0..d {
        a[i * d + i] += lambda;
    }
    let inv = invert(&a, d)?;
    Ok((0..d)
        .map(|i| (0..d).map(|k| inv[i * d + k] * b[k]).sum())
        .collect())
}

/// Attribution of every row by ABLATION: refit without row `i` and report the change of the held-out
/// loss on `probe`. Positive = the row helped.
pub fn ablation_attribution(
    xs: &[Vec<f32>],
    ys: &[f32],
    probe: &[(Vec<f32>, f32)],
    lambda: f64,
) -> Result<Vec<f64>> {
    if xs.len() > 2048 {
        return Err(bad("ablation: at most 2048 rows"));
    }
    let loss = |w: &[f64]| -> f64 {
        probe
            .iter()
            .map(|(x, y)| {
                (x.iter().zip(w).map(|(a, b)| *a as f64 * b).sum::<f64>() - *y as f64).powi(2)
            })
            .sum()
    };
    let base = loss(&ridge_fit(xs, ys, lambda)?);
    (0..xs.len())
        .map(|i| {
            let (xi, yi): (Vec<Vec<f32>>, Vec<f32>) = xs
                .iter()
                .zip(ys)
                .enumerate()
                .filter(|(j, _)| *j != i)
                .map(|(_, (x, y))| (x.clone(), *y))
                .unzip();
            Ok(loss(&ridge_fit(&xi, &yi, lambda)?) - base)
        })
        .collect()
}

// =============================================================================
// CAP-158 storage-quota bounded compaction
// =============================================================================

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct QuotaRow {
    pub id: String,
    pub domain: String,
    pub embedding: Vec<f32>,
    pub bytes: usize,
}

/// Summary that replaces compacted rows: centroid of their embeddings, count and the ids it absorbed
/// (kept for audit and unlearning).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CompactedSummary {
    pub domain: String,
    pub centroid: Vec<f32>,
    pub count: usize,
    pub absorbed_ids: Vec<String>,
}

/// While total bytes exceed `quota`, distils the OLDEST rows of the largest domain into a summary
/// (a summary costs `centroid * 4 + 32 * ids` bytes). Returns the summaries created.
pub fn compact_to_quota(
    rows: &mut Vec<QuotaRow>,
    quota: usize,
    batch: usize,
) -> Result<Vec<CompactedSummary>> {
    let batch = batch.clamp(2, 4096);
    let mut out: Vec<CompactedSummary> = Vec::new();
    let size = |rows: &Vec<QuotaRow>, s: &Vec<CompactedSummary>| {
        rows.iter().map(|r| r.bytes).sum::<usize>()
            + s.iter()
                .map(|x| x.centroid.len() * 4 + 32 * x.absorbed_ids.len())
                .sum::<usize>()
    };
    let mut guard = 0;
    while size(rows, &out) > quota {
        guard += 1;
        let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
        for r in rows.iter() {
            *counts.entry(&r.domain).or_default() += 1;
        }
        let Some((dom, n)) = counts
            .into_iter()
            .max_by_key(|x| x.1)
            .map(|(d, n)| (d.to_string(), n))
        else {
            break;
        };
        if n < 2 || guard > 100_000 {
            return Err(bad("quota: cannot compact further"));
        }
        let take: Vec<usize> = rows
            .iter()
            .enumerate()
            .filter(|(_, r)| r.domain == dom)
            .map(|(i, _)| i)
            .take(batch.min(n))
            .collect();
        let d = rows[take[0]].embedding.len();
        let mut c = vec![0.0f32; d];
        let mut ids = Vec::new();
        for &i in &take {
            for (a, x) in c.iter_mut().zip(&rows[i].embedding) {
                *a += x / take.len() as f32;
            }
            ids.push(rows[i].id.clone());
        }
        for &i in take.iter().rev() {
            rows.remove(i);
        }
        out.push(CompactedSummary {
            domain: dom,
            centroid: c,
            count: ids.len(),
            absorbed_ids: ids,
        });
    }
    Ok(out)
}
