// =============================================================================
// Security references in this file: CWE-306, CWE-352, CWE-20, CWE-22, CWE-345, NIST SI-7, CWE-400, CWE-200 (cited in the comments below).
//
// File: crates/nexus-runtime/src/xiv_growth.rs
// Purpose: Fourth mode Domain XIV growth-plane developer API (2026-12-08, lead thread):
//   - CAP-531 `POST /v1/nexus/growth/consolidate`: in-process, memory-bounded (< 64 MiB) self-training
//     of 4 KiB micro-cells (32 x 32 f32) over verified `.nxdataset` rows, expert mitosis (the parent
//     cell splits into two specialised children when its loss stays above a threshold), the CAP-133
//     sealed canary gate, and a hot swap into the live plane plus an append-only `.nxdelta` record,
//     with no server restart. `every_secs` schedules the same pass in the background.
//   - CAP-532 `POST /v1/nexus/growth/unlearn`: revokes lineage: unmounts every micro-cell derived from
//     a listed lineage hash, source document or peer key, tombstones matching SEG 4 engram keys and
//     purges matching `.nxdataset` rows, in one call, timed.
//   - CAP-533 `POST /v1/nexus/growth/respond` + `GET /v1/nexus/growth/stacktrace/{response_id}`:
//     every plane response records its neural stack trace: activated micro-cell ids in order,
//     concept-centroid similarity, SEG 4 engram citations and TracIn influence scores of the
//     `.nxdataset` rows the cell was trained on.
//   - CAP-535 `POST /v1/nexus/harvest/teacher`: a teacher model from the models folder answers domain probes
//     twice (bit-exact determinism check); outputs pass text checks and an optional import-free
//     WebAssembly verifier (wasmi, fuel-capped); accepted traces become verified `.nxdataset` rows and
//     are compiled into student micro-cells through the same gated hot swap.
//   - CAP-557 `POST /v1/nexus/engrams/{build,mount,unmount,query}`: hot-swappable memory-mapped SEG 4
//     engram packs (`<models>/.engrams/<name>.nxengram` + `.meta.json`), queried through a
//     cross-attention gate that mixes the hit values into a caller-supplied hidden state.
// Scope (honest): the plane is NEXUS's own micro-cell layer (dreaming.rs `MicroCell` shape). It is not
//   spliced into the transformer forward pass of a loaded LLM; the stack trace covers responses the
//   plane produced, and the engram gate takes the hidden vector the caller passes.
// Inputs:  JSON bodies (untrusted); `.nxengram` files under the models folder.
// Outputs: JSON reports; `<models>/.growth/plane.nxdelta`, `<models>/.engrams/*`.
// Trust boundary: HTTP client -> runtime. All routes are management routes (token when configured,
//   cross-origin refused; CWE-306, CWE-352).
// Security controls:
//   - CWE-20: names `[a-z0-9_.-]{1,64}`, lists and texts size-capped, floats must be finite.
//   - CWE-22: engram files only under `<models>/.engrams/`, names allow-listed (no separators).
//   - CWE-345 / NIST SI-7: engram packs verified against the SHA-256 in their meta file before mount;
//     SEG 4 layout checked (magic, exact length, sorted unique keys) before any lookup; every
//     hot swap and revocation is a hash-chained `.nxdelta` record.
//   - CWE-400: <= 4096 rows per pass, <= 2000 epochs, trainer budget 64 MiB (fails closed above),
//     <= 256 cells, <= 16 packs, <= 1024 stored traces, <= 4 schedules, packs <= 256 MiB.
//   - CWE-200: traces carry ids and scores, never the stored solutions of other rows.
//   - SECURITY-WARNING (mmap): a mounted pack is memory-mapped read-only; a process that rewrites the
//     file while it is mounted could change bytes under the reader. Packs live in a runtime-owned
//     folder and are re-verified on every mount; unmount before replacing a pack.
// Dependencies: crate::fourth_mode_growth (BoundedCellTrainer, CanarySuite, trigram_features),
//   crate::fourth_mode_core (NxDeltaOverlay), crate::fourth_mode_iii_v_closure (engram_key, SEG 4),
//   memmap2 (workspace pin, already used for model files), wasmi (already pinned for CAP-428). No new crate.
// =============================================================================

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Instant;

use axum::extract::{Path as AxPath, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};

use crate::fourth_mode_core::NxDeltaOverlay;
use crate::fourth_mode_growth::{trigram_features, BoundedCellTrainer, CanarySuite};
use crate::server::RuntimeAppState;

/// Feature width: a 32 x 32 f32 cell is exactly 4 KiB.
pub const D: usize = 32;
/// Trainer RAM budget of one consolidation pass (CAP-531: < 64 MB).
pub const TRAIN_BUDGET_BYTES: usize = 64 * 1024 * 1024;
const MAX_ROWS: usize = 4096;
const MAX_CELLS: usize = 256;
const MAX_PACKS: usize = 16;
const MAX_TRACES: usize = 1024;
const MAX_SCHEDULES: usize = 4;
const MAX_PACK_BYTES: u64 = 256 * 1024 * 1024;
const MAX_TEXT: usize = 16 * 1024;

fn refuse(status: StatusCode, msg: &str) -> Response {
    (
        status,
        Json(json!({"error": {"message": msg, "type": "invalid_request_error"}})),
    )
        .into_response()
}

fn valid_name(s: &str) -> bool {
    (1..=64).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"._-".contains(&b))
        && !s.starts_with('.')
}

fn cos(a: &[f32], b: &[f32]) -> f32 {
    let (mut d, mut na, mut nb) = (0f32, 0f32, 0f32);
    for (x, y) in a.iter().zip(b) {
        d += x * y;
        na += x * x;
        nb += y * y;
    }
    if na <= 0.0 || nb <= 0.0 {
        0.0
    } else {
        d / (na.sqrt() * nb.sqrt())
    }
}

fn matvec(w: &[f32], x: &[f32]) -> Vec<f32> {
    (0..D)
        .map(|r| {
            w[r * D..(r + 1) * D]
                .iter()
                .zip(x)
                .map(|(a, b)| a * b)
                .sum()
        })
        .collect()
}

fn sha_hex(parts: &[&[u8]]) -> String {
    let mut h = Sha256::new();
    for p in parts {
        h.update((p.len() as u64).to_le_bytes());
        h.update(p);
    }
    hex::encode(h.finalize())
}

// ----------------------------------------------------------------------------- plane state

/// One mounted micro-cell with everything needed to revoke and attribute it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PlaneCell {
    pub id: String,
    pub weights: Vec<f32>,
    /// Mean input feature of the rows the cell was trained on (concept centroid).
    pub centroid: Vec<f32>,
    /// `.nxdataset` rows it was trained on: (row_id, input features, target features).
    pub rows: Vec<(String, Vec<f32>, Vec<f32>)>,
    pub lineage: BTreeSet<String>,
    pub source_docs: BTreeSet<String>,
    pub peers: BTreeSet<String>,
}

/// Answer vocabulary entry: a verified solution text and its features.
#[derive(Debug, Clone)]
struct Answer {
    text: String,
    feat: Vec<f32>,
    lineage: String,
}

/// A mounted SEG 4 pack: the read-only map plus the parsed header.
struct MountedPack {
    map: memmap2::Mmap,
    d: usize,
    n: usize,
    meta: PackMeta,
    tombstones: BTreeSet<u64>,
}

impl MountedPack {
    fn key(&self, i: usize) -> u64 {
        let o = 20 + i * 8;
        u64::from_le_bytes(self.map[o..o + 8].try_into().unwrap_or([0; 8]))
    }
    /// O(log n) binary search directly over the mapped key column.
    fn find(&self, key: u64) -> Option<usize> {
        let (mut lo, mut hi) = (0usize, self.n);
        while lo < hi {
            let mid = (lo + hi) / 2;
            match self.key(mid).cmp(&key) {
                std::cmp::Ordering::Less => lo = mid + 1,
                std::cmp::Ordering::Greater => hi = mid,
                std::cmp::Ordering::Equal => return Some(mid),
            }
        }
        None
    }
    fn value(&self, i: usize) -> Vec<f32> {
        let o = 20 + self.n * 8 + i * self.d * 4;
        self.map[o..o + self.d * 4]
            .as_chunks::<4>()
            .0
            .iter()
            .map(|c| f32::from_le_bytes([c[0], c[1], c[2], c[3]]))
            .collect()
    }
}

/// Sidecar of a pack: digest of the SEG 4 bytes and per-key provenance.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PackMeta {
    pub seg4_sha256: String,
    pub d: usize,
    /// key (16 hex) -> fact provenance.
    pub keys: BTreeMap<String, FactMeta>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FactMeta {
    pub key_text: String,
    pub value_text: String,
    pub doc_id: String,
    pub lineage: String,
}

#[derive(Debug, Clone, Serialize)]
struct Trace {
    response_id: String,
    answer: String,
    activated_cells: Vec<serde_json::Value>,
    engram_citations: Vec<serde_json::Value>,
    tracin: Vec<serde_json::Value>,
    /// Profile row 1860: cell-vote uncertainty measured when the answer was produced (served as a header, not in the body).
    #[serde(skip)]
    uncertainty: Option<crate::xiv_layer::HopUncertainty>,
}

#[derive(Default)]
struct Plane {
    cells: BTreeMap<String, PlaneCell>,
    answers: Vec<Answer>,
    overlay: Option<NxDeltaOverlay>,
    next_cell: usize,
    packs: BTreeMap<String, MountedPack>,
    /// Tombstoned engram keys per pack name (kept across unmount/mount).
    pack_tombstones: BTreeMap<String, BTreeSet<u64>>,
    traces: VecDeque<Trace>,
    trace_seq: u64,
    schedules: BTreeMap<String, ScheduleInfo>,
}

#[derive(Debug, Clone, Serialize)]
struct ScheduleInfo {
    id: String,
    every_secs: u64,
    runs: u64,
    last: Option<serde_json::Value>,
    #[serde(skip)]
    handle: Option<Arc<tokio::task::JoinHandle<()>>>,
}

/// One plane per models folder (tests run several servers in one process).
fn planes() -> &'static Mutex<BTreeMap<PathBuf, Plane>> {
    static P: OnceLock<Mutex<BTreeMap<PathBuf, Plane>>> = OnceLock::new();
    P.get_or_init(|| Mutex::new(BTreeMap::new()))
}

fn with_plane<T>(models_dir: &Path, f: impl FnOnce(&mut Plane) -> T) -> T {
    let mut all = planes().lock().unwrap_or_else(|p| p.into_inner());
    let plane = all.entry(models_dir.to_path_buf()).or_default();
    f(plane)
}

fn growth_dir(models_dir: &Path) -> PathBuf {
    models_dir.join(".growth")
}

/// Persists the overlay (write to a temp file, then rename: no torn sidecar).
fn save_overlay(models_dir: &Path, ov: &NxDeltaOverlay) -> crate::Result<()> {
    let dir = growth_dir(models_dir);
    std::fs::create_dir_all(&dir)?;
    let tmp = dir.join("plane.nxdelta.tmp");
    std::fs::write(&tmp, ov.to_sidecar_bytes()?)?;
    std::fs::rename(&tmp, dir.join("plane.nxdelta"))?;
    Ok(())
}

/// The plane's answer to `prompt`: route to the best cell by centroid similarity, apply it, pick the
/// answer whose features are closest to the cell output. Returns (answer, ordered activations).
/// Most cells that vote in one uncertainty reading and most training rows averaged for a plane reading (CWE-400).
const EPI_MAX_CELLS: usize = 64;
const EPI_MAX_ROWS: usize = 256;

/// Profile row 1860: BALD split over the answer votes of the `k` most activated cells for input `x`. Each cell's vote is a
/// distribution over the plane's answers, proportional to max(0, cos(W_cell x, answer features)) (uniform when no answer
/// is positively aligned). Returns (probability of the top answer under the mean vote, aleatoric, epistemic) in nats.
fn cells_bald(
    cells: &BTreeMap<String, PlaneCell>,
    answers: &[Answer],
    x: &[f32],
    k: usize,
) -> Option<(f64, f64, f64, usize)> {
    if answers.is_empty() || cells.is_empty() {
        return None;
    }
    let mut acts: Vec<(f32, &PlaneCell)> = cells
        .values()
        .map(|c| {
            let y = matvec(&c.weights, x);
            let norm = y.iter().map(|v| v * v).sum::<f32>().sqrt();
            (cos(x, &c.centroid) * norm, c)
        })
        .collect();
    acts.sort_by(|a, b| b.0.partial_cmp(&a.0).unwrap_or(std::cmp::Ordering::Equal));
    let k = k.clamp(1, EPI_MAX_CELLS).min(acts.len());
    let dists: Vec<Vec<f32>> = acts[..k]
        .iter()
        .map(|(_, c)| {
            let y = matvec(&c.weights, x);
            let raw: Vec<f64> = answers
                .iter()
                .map(|a| (cos(&y, &a.feat) as f64).max(0.0))
                .collect();
            let sum: f64 = raw.iter().sum();
            if sum > 0.0 && sum.is_finite() {
                raw.iter().map(|v| (v / sum) as f32).collect()
            } else {
                vec![1.0 / answers.len() as f32; answers.len()]
            }
        })
        .collect();
    let u = crate::uncertainty::decompose_categorical(&dists).ok()?;
    let top = u.mean_distribution.iter().cloned().fold(0.0f64, f64::max);
    Some((top, u.aleatoric, u.epistemic, k))
}

/// Profile row 1860: the plane's uncertainty averaged over (at most 256 of) its own training rows, after a consolidation
/// or an unlearning pass. `None` when the plane has no cells, answers or rows.
fn plane_epistemic(p: &Plane, k: usize) -> Option<crate::xiv_layer::HopUncertainty> {
    let mut n = 0usize;
    let (mut m, mut a, mut e) = (0.0, 0.0, 0.0);
    let mut votes = 0usize;
    for (_, x, _) in p
        .cells
        .values()
        .flat_map(|c| c.rows.iter())
        .take(EPI_MAX_ROWS)
    {
        if let Some((tm, ta, te, kk)) = cells_bald(&p.cells, &p.answers, x, k) {
            m += tm;
            a += ta;
            e += te;
            votes = kk;
            n += 1;
        }
    }
    (n > 0).then(|| crate::xiv_layer::HopUncertainty {
        mean: m / n as f64,
        aleatoric: a / n as f64,
        epistemic: e / n as f64,
        slices: votes,
        model: "cell-bald",
    })
}

fn plane_answer(
    cells: &BTreeMap<String, PlaneCell>,
    answers: &[Answer],
    prompt: &str,
) -> (String, Vec<(String, f32, f32)>, Vec<f32>) {
    let x = trigram_features(prompt, D);
    let mut acts: Vec<(String, f32, f32)> = cells
        .values()
        .map(|c| {
            let sim = cos(&x, &c.centroid);
            let y = matvec(&c.weights, &x);
            let norm = y.iter().map(|v| v * v).sum::<f32>().sqrt();
            (c.id.clone(), sim * norm, sim)
        })
        .collect();
    acts.sort_by(|a, b| b.1.partial_cmp(&a.1).unwrap_or(std::cmp::Ordering::Equal));
    let Some(top) = acts.first().and_then(|a| cells.get(&a.0)) else {
        return (String::new(), acts, x);
    };
    // XIV quality 14: the routed cell is the one whose weights produce this answer.
    crate::xiv_engine::touch_cell(&top.id);
    let y = matvec(&top.weights, &x);
    let best = answers.iter().max_by(|a, b| {
        cos(&y, &a.feat)
            .partial_cmp(&cos(&y, &b.feat))
            .unwrap_or(std::cmp::Ordering::Equal)
    });
    (best.map(|a| a.text.clone()).unwrap_or_default(), acts, x)
}

// ----------------------------------------------------------------------------- CAP-531

#[derive(Debug, Clone, Deserialize)]
pub struct CanaryItem {
    pub prompt: String,
    pub expect: String,
}

/// Body of `POST /v1/nexus/growth/consolidate`.
#[derive(Debug, Clone, Deserialize)]
pub struct ConsolidateRequest {
    /// Only rows carrying this domain tag (all rows when absent).
    pub domain: Option<String>,
    /// row_id -> problem text. Rows store a problem hash, not the problem, so the caller supplies the
    /// text the cell should learn to map; rows without an entry use their domain tags + hash.
    #[serde(default)]
    pub inputs: BTreeMap<String, String>,
    #[serde(default)]
    pub layer: u32,
    pub epochs: Option<usize>,
    pub lr: Option<f32>,
    /// Parent loss above which the cell splits (expert mitosis). Default 0.02.
    pub mitosis_loss: Option<f32>,
    /// Sealed canary suite; defaults to the training rows themselves.
    #[serde(default)]
    pub canary: Vec<CanaryItem>,
    pub baseline_pass_rate: Option<f32>,
    pub tolerance: Option<f32>,
    /// Run this pass again every N seconds in the background (1..=86400).
    pub every_secs: Option<u64>,
    /// CAP-127: drop exact and near duplicate rows (word 3-shingle Jaccard >= this value, 0.5..=1.0) and
    /// train easy rows before hard ones. Off when absent.
    #[serde(default)]
    pub curriculum_near_dup: Option<f32>,
    /// CAP-140: only rows whose SPDX licence is on this list may enter the cell; the others are named in
    /// `licence_excluded`. All rows are used when absent.
    #[serde(default)]
    pub accepted_licences: Option<Vec<String>>,
    /// CAP-198: scrub e-mail addresses, phone numbers, IPv4 addresses, SSN-shaped numbers and secrets from
    /// the problem and answer text before training.
    #[serde(default)]
    pub scrub_pii: bool,
    /// CAP-126: also return the DPO pairs (verified answer vs failed attempt) of the rows used.
    #[serde(default)]
    pub contrastive_pairs: bool,
}

fn kmeans2(xs: &[Vec<f32>]) -> Vec<usize> {
    // Seeds: the two most distant points (deterministic), then 16 Lloyd iterations.
    let mut best = (0, 1, -1.0f32);
    for i in 0..xs.len() {
        for j in i + 1..xs.len() {
            let d: f32 = xs[i]
                .iter()
                .zip(&xs[j])
                .map(|(a, b)| (a - b) * (a - b))
                .sum();
            if d > best.2 {
                best = (i, j, d);
            }
        }
    }
    let mut c = [xs[best.0].clone(), xs[best.1].clone()];
    let mut asg = vec![0usize; xs.len()];
    for _ in 0..16 {
        for (i, x) in xs.iter().enumerate() {
            let d0: f32 = x.iter().zip(&c[0]).map(|(a, b)| (a - b) * (a - b)).sum();
            let d1: f32 = x.iter().zip(&c[1]).map(|(a, b)| (a - b) * (a - b)).sum();
            asg[i] = usize::from(d1 < d0);
        }
        for (k, ck) in c.iter_mut().enumerate() {
            let members: Vec<&Vec<f32>> = xs
                .iter()
                .zip(&asg)
                .filter(|(_, a)| **a == k)
                .map(|(x, _)| x)
                .collect();
            if !members.is_empty() {
                *ck = (0..D)
                    .map(|d| members.iter().map(|m| m[d]).sum::<f32>() / members.len() as f32)
                    .collect();
            }
        }
    }
    asg
}

fn centroid(xs: &[&Vec<f32>]) -> Vec<f32> {
    (0..D)
        .map(|d| xs.iter().map(|x| x[d]).sum::<f32>() / xs.len().max(1) as f32)
        .collect()
}

/// One training example for the plane: problem text -> verified answer, with its provenance.
#[derive(Debug, Clone)]
pub struct TrainItem {
    pub row_id: String,
    pub input: String,
    pub answer: String,
    pub lineage: String,
    pub source_doc: String,
    pub peer: String,
}

/// Training knobs shared by consolidation (CAP-531) and teacher harvesting (CAP-535).
#[derive(Debug, Clone)]
pub struct TrainKnobs {
    pub layer: u32,
    pub epochs: usize,
    pub lr: f32,
    pub mitosis_loss: f32,
    pub canary: Vec<(String, String)>,
    pub baseline_pass_rate: f32,
    pub tolerance: f32,
}

/// Trains cells on `items` (expert mitosis when the parent underfits), gates the candidate plane with the
/// sealed canary suite (defaults to the items themselves) and hot-swaps the cells in when it passes.
pub fn train_items(
    models_dir: &Path,
    items: &[TrainItem],
    k: &TrainKnobs,
) -> crate::Result<serde_json::Value> {
    let bad = |m: &str| crate::RuntimeError::InvalidInput(format!("growth plane: {m}"));
    let t0 = Instant::now();
    if !(1..=2000).contains(&k.epochs)
        || !(k.lr.is_finite() && k.lr > 0.0 && k.lr <= 10.0)
        || !k.mitosis_loss.is_finite()
        || k.layer > 255
    {
        return Err(bad("epochs 1..=2000, lr in (0, 10], layer <= 255"));
    }
    if items.len() < 2 || items.len() > MAX_ROWS {
        return Err(bad("needs 2..=4096 verified items"));
    }
    if items
        .iter()
        .any(|i| i.input.len() > MAX_TEXT || i.answer.len() > MAX_TEXT)
        || k.canary.len() > 4096
        || k.canary
            .iter()
            .any(|(p, e)| p.len() > MAX_TEXT || e.len() > MAX_TEXT)
    {
        return Err(bad("text too long or too many canaries"));
    }
    let data: Vec<(String, Vec<f32>, Vec<f32>)> = items
        .iter()
        .map(|i| {
            (
                i.row_id.clone(),
                trigram_features(&i.input, D),
                trigram_features(&i.answer, D),
            )
        })
        .collect();

    // SECURITY: fixed RAM budget; the trainer fails closed when a cell would exceed it (CWE-400).
    let mut trainer = BoundedCellTrainer {
        budget_bytes: TRAIN_BUDGET_BYTES,
        peak_bytes: 0,
    };
    let pairs: Vec<(Vec<f32>, Vec<f32>)> = data
        .iter()
        .map(|(_, x, y)| (x.clone(), y.clone()))
        .collect();
    let mut parent = vec![0f32; D * D];
    let parent_loss = trainer.train_cell(&mut parent, D, D, &pairs, k.epochs, k.lr)?;

    // Expert mitosis (CAP-122): a parent that cannot fit its rows splits into two children that start
    // from the parent's weights and specialise on the two clusters of their inputs.
    let mut groups: Vec<(Vec<f32>, Vec<usize>, f32)> = Vec::new();
    let mitosis = parent_loss > k.mitosis_loss && data.len() >= 4;
    if mitosis {
        let xs: Vec<Vec<f32>> = data.iter().map(|d| d.1.clone()).collect();
        let asg = kmeans2(&xs);
        for c in 0..2 {
            let idx: Vec<usize> = (0..data.len()).filter(|i| asg[*i] == c).collect();
            if idx.is_empty() {
                continue;
            }
            let sub: Vec<(Vec<f32>, Vec<f32>)> = idx.iter().map(|&i| pairs[i].clone()).collect();
            let mut w = parent.clone();
            let l = trainer.train_cell(&mut w, D, D, &sub, k.epochs, k.lr)?;
            groups.push((w, idx, l));
        }
    } else {
        groups.push((parent.clone(), (0..data.len()).collect(), parent_loss));
    }

    // Candidate plane = mounted cells + the new ones; answers = known answers + these items.
    let (mut cand_cells, mut answers, next) = with_plane(models_dir, |p| {
        (p.cells.clone(), p.answers.clone(), p.next_cell)
    });
    for it in items {
        if !answers.iter().any(|a| a.text == it.answer) {
            answers.push(Answer {
                text: it.answer.clone(),
                feat: trigram_features(&it.answer, D),
                lineage: it.lineage.clone(),
            });
        }
    }
    let mut new_ids = Vec::new();
    let mut child_losses = Vec::new();
    for (n, (w, idx, l)) in groups.iter().enumerate() {
        let id = format!("cell_l{:02}_k{:03}", k.layer, next + n);
        crate::xiv_engine::touch_cell(&id);
        let members: Vec<&Vec<f32>> = idx.iter().map(|&i| &data[i].1).collect();
        let cell = PlaneCell {
            id: id.clone(),
            weights: w.clone(),
            centroid: centroid(&members),
            rows: idx.iter().map(|&i| data[i].clone()).collect(),
            lineage: idx.iter().map(|&i| items[i].lineage.clone()).collect(),
            source_docs: idx
                .iter()
                .flat_map(|&i| [items[i].row_id.clone(), items[i].source_doc.clone()])
                .filter(|d| !d.is_empty())
                .collect(),
            peers: idx
                .iter()
                .map(|&i| items[i].peer.clone())
                .filter(|p| !p.is_empty())
                .collect(),
        };
        cand_cells.insert(id.clone(), cell);
        new_ids.push(id);
        child_losses.push(*l);
    }
    if cand_cells.len() > MAX_CELLS {
        return Err(bad(
            "plane is full (256 cells): unlearn or apoptose cells first",
        ));
    }

    // CAP-133 canary gate on the CANDIDATE plane (sealed hash checked inside `gate`).
    let canary: Vec<(String, String)> = if k.canary.is_empty() {
        items
            .iter()
            .map(|i| (i.input.clone(), i.answer.clone()))
            .collect()
    } else {
        k.canary.clone()
    };
    let suite = CanarySuite::seal(canary, k.baseline_pass_rate)?;
    let (passed, pass_rate) =
        suite.gate(k.tolerance, |p| plane_answer(&cand_cells, &answers, p).0)?;

    let mut overlay_records = 0usize;
    if passed {
        // Hot swap: one short lock; requests keep being served by the old plane until the swap.
        let ov = with_plane(models_dir, |p| -> crate::Result<NxDeltaOverlay> {
            let ov = p
                .overlay
                .get_or_insert_with(|| NxDeltaOverlay::new(sha_hex(&[b"nexus-growth-plane-v1"])));
            for id in &new_ids {
                let c = &cand_cells[id];
                let bytes: Vec<u8> = c.weights.iter().flat_map(|w| w.to_le_bytes()).collect();
                ov.append(id, 0, &bytes)?;
                p.cells.insert(id.clone(), c.clone());
            }
            p.answers = answers.clone();
            p.next_cell += new_ids.len();
            overlay_records = ov.records.len();
            Ok(ov.clone())
        })?;
        save_overlay(models_dir, &ov)?;
    }
    Ok(json!({
        "rows_used": items.len(),
        "mitosis": mitosis,
        "parent_loss": parent_loss,
        "child_losses": child_losses,
        "cells_added": if passed { new_ids.clone() } else { Vec::new() },
        "candidate_cells": new_ids,
        "canary": {"passed": passed, "pass_rate": pass_rate, "sealed_sha256": suite.sealed_sha256},
        "hot_swapped": passed,
        "peak_train_bytes": trainer.peak_bytes,
        "ram_budget_bytes": TRAIN_BUDGET_BYTES,
        "cell_bytes": D * D * 4,
        "overlay_records": overlay_records,
        "elapsed_ms": t0.elapsed().as_secs_f64() * 1e3,
    }))
}

/// Runs one consolidation pass over verified ledger rows. Synchronous and CPU-bound: call it from a
/// blocking thread.
pub fn consolidate(
    models_dir: &Path,
    rows: Vec<crate::fourth_mode::NxDatasetRow>,
    req: &ConsolidateRequest,
) -> crate::Result<serde_json::Value> {
    if req.inputs.values().any(|t| t.len() > MAX_TEXT) {
        return Err(crate::RuntimeError::InvalidInput(
            "consolidate: input text above 16 KiB".into(),
        ));
    }
    // CAP-140: a row whose licence is not accepted taints the cell, so it stays out and is reported.
    let mut licence_excluded: Vec<String> = Vec::new();
    let accepted: Option<Vec<&str>> = req
        .accepted_licences
        .as_ref()
        .map(|l| l.iter().map(String::as_str).collect());
    if let Some(n) = req.curriculum_near_dup {
        if !n.is_finite() || !(0.5..=1.0).contains(&n) {
            return Err(crate::RuntimeError::InvalidInput(
                "consolidate: curriculum_near_dup must be 0.5..=1.0".into(),
            ));
        }
    }
    let rows: Vec<crate::fourth_mode::NxDatasetRow> = rows
        .into_iter()
        .filter(|r| {
            req.domain
                .as_ref()
                .is_none_or(|d| r.domain_tags.iter().any(|t| t == d))
        })
        .filter(|r| match &accepted {
            Some(ok) => {
                let pass = crate::fourth_mode_growth::propagate_licence_taint(
                    &[r.spdx_license.as_str()],
                    ok,
                )
                .is_ok();
                if !pass {
                    licence_excluded.push(r.row_id.clone());
                }
                pass
            }
            None => true,
        })
        .take(MAX_ROWS)
        .collect();
    // CAP-126: pairs come from the rows that kept a failed attempt next to the verified answer.
    let pairs = if req.contrastive_pairs {
        let mut attempts = Vec::new();
        for r in &rows {
            if let Some(neg) = &r.failed_attempt_dpo_negative {
                attempts.push(crate::fourth_mode_growth::Attempt {
                    problem_hash: r.problem_ast_hash.clone(),
                    text: neg.clone(),
                    passed: false,
                });
                attempts.push(crate::fourth_mode_growth::Attempt {
                    problem_hash: r.problem_ast_hash.clone(),
                    text: r.verified_solution_dpo_positive.clone(),
                    passed: true,
                });
            }
        }
        Some(crate::fourth_mode_growth::build_contrastive_pairs(
            &attempts, 1.0,
        ))
    } else {
        None
    };
    let scrub = |t: String| -> String {
        if req.scrub_pii {
            crate::fourth_mode_assimilation::scrub_pii(&t)
        } else {
            t
        }
    };
    let mut scrubbed_rows = 0usize;
    let mut items: Vec<TrainItem> =
        rows.into_iter()
            .map(|r| {
                let input = req.inputs.get(&r.row_id).cloned().unwrap_or_else(|| {
                    format!("{} {}", r.domain_tags.join(" "), r.problem_ast_hash)
                });
                let answer = r.verified_solution_dpo_positive.clone();
                let (input2, answer2) = (scrub(input.clone()), scrub(answer.clone()));
                if input2 != input || answer2 != answer {
                    scrubbed_rows += 1;
                }
                TrainItem {
                    input: input2,
                    answer: answer2,
                    lineage: r.merkle_lineage_hash.clone(),
                    source_doc: r.problem_ast_hash.clone(),
                    peer: r.origin_peer_pubkey.clone(),
                    row_id: r.row_id,
                }
            })
            .collect();
    // CAP-127: duplicates out, easy before hard. A row's difficulty counts a failed attempt as one failure.
    let mut dropped_duplicates = 0usize;
    if let Some(near) = req.curriculum_near_dup {
        let before = items.len();
        let cur: Vec<crate::fourth_mode_growth::CurriculumItem> = items
            .iter()
            .map(|i| crate::fourth_mode_growth::CurriculumItem {
                text: i.input.clone(),
                attempts: 1,
                failures: 0,
            })
            .collect();
        let kept = crate::fourth_mode_growth::build_curriculum(&cur, near);
        let mut pool = std::mem::take(&mut items);
        for k in kept {
            if let Some(pos) = pool.iter().position(|i| i.input == k.text) {
                items.push(pool.remove(pos));
            }
        }
        dropped_duplicates = before - items.len();
    }
    let knobs = TrainKnobs {
        layer: req.layer,
        epochs: req.epochs.unwrap_or(400),
        lr: req.lr.unwrap_or(0.5),
        mitosis_loss: req.mitosis_loss.unwrap_or(0.02),
        canary: req
            .canary
            .iter()
            .map(|c| (c.prompt.clone(), c.expect.clone()))
            .collect(),
        baseline_pass_rate: req.baseline_pass_rate.unwrap_or(0.9),
        tolerance: req.tolerance.unwrap_or(0.0),
    };
    let mut out = train_items(models_dir, &items, &knobs)?;
    if let Some(o) = out.as_object_mut() {
        o.insert(
            "connected_rows".into(),
            serde_json::json!({
                "licence_excluded": licence_excluded,
                "scrubbed_rows": scrubbed_rows,
                "duplicates_dropped": dropped_duplicates,
                "contrastive_pairs": pairs,
            }),
        );
    }
    Ok(out)
}

/// `POST /v1/nexus/growth/consolidate`.
pub async fn handle_consolidate(
    State(state): State<Arc<RuntimeAppState>>,
    ep: Option<axum::Extension<crate::xiv_layer::EpistemicSlot>>,
    Json(req): Json<ConsolidateRequest>,
) -> Response {
    if let Some(s) = req.every_secs {
        if !(1..=86_400).contains(&s) {
            return refuse(StatusCode::BAD_REQUEST, "every_secs 1..=86400");
        }
        let full = with_plane(&state.models_dir, |p| p.schedules.len() >= MAX_SCHEDULES);
        if full {
            return refuse(
                StatusCode::TOO_MANY_REQUESTS,
                "at most 4 consolidation schedules",
            );
        }
    }
    let rows: Vec<_> = state
        .dataset_ledger
        .read()
        .await
        .rows
        .values()
        .cloned()
        .collect();
    let dir = state.models_dir.clone();
    let r2 = req.clone();
    let out = match crate::xiv_engine::spawn_blocking(move || consolidate(&dir, rows, &r2)).await {
        Ok(Ok(v)) => v,
        Ok(Err(e)) => return crate::server::api_error_response(e),
        Err(_) => {
            return refuse(
                StatusCode::INTERNAL_SERVER_ERROR,
                "consolidation task failed",
            )
        }
    };
    let mut body = out;
    if let Some(secs) = req.every_secs {
        let id = format!(
            "sched_{}",
            &sha_hex(&[
                state.models_dir.to_string_lossy().as_bytes(),
                &Instant::now().elapsed().as_nanos().to_le_bytes(),
                &std::process::id().to_le_bytes(),
                format!("{:?}", std::time::SystemTime::now()).as_bytes()
            ])[..16]
        );
        let st = state.clone();
        let sid = id.clone();
        let mut sreq = req.clone();
        sreq.every_secs = None;
        let handle = tokio::spawn(async move {
            let mut tick = tokio::time::interval(std::time::Duration::from_secs(secs));
            tick.tick().await; // the first tick fires at once: this call already ran the pass
            loop {
                tick.tick().await;
                let rows: Vec<_> = st
                    .dataset_ledger
                    .read()
                    .await
                    .rows
                    .values()
                    .cloned()
                    .collect();
                let dir = st.models_dir.clone();
                let r = sreq.clone();
                let res =
                    crate::xiv_engine::spawn_blocking(move || consolidate(&dir, rows, &r)).await;
                let summary = match res {
                    Ok(Ok(v)) => {
                        json!({"ok": true, "cells_added": v["cells_added"], "canary": v["canary"]})
                    }
                    Ok(Err(e)) => json!({"ok": false, "error": e.to_string()}),
                    Err(_) => json!({"ok": false, "error": "task failed"}),
                };
                let gone = with_plane(&st.models_dir, |p| match p.schedules.get_mut(&sid) {
                    Some(s) => {
                        s.runs += 1;
                        s.last = Some(summary);
                        false
                    }
                    None => true,
                });
                if gone {
                    break;
                }
            }
        });
        with_plane(&state.models_dir, |p| {
            p.schedules.insert(
                id.clone(),
                ScheduleInfo {
                    id: id.clone(),
                    every_secs: secs,
                    runs: 0,
                    last: None,
                    handle: Some(Arc::new(handle)),
                },
            );
        });
        body["schedule_id"] = json!(id);
    }
    record_plane_hop(&state, ep.as_ref());
    Json(body).into_response()
}

/// Profile row 1860: records the plane's cell-vote uncertainty (top 5 cells per row) when the layer asked for it.
fn record_plane_hop(
    state: &RuntimeAppState,
    ep: Option<&axum::Extension<crate::xiv_layer::EpistemicSlot>>,
) {
    if let Some(axum::Extension(slot)) = ep {
        if let Some(h) = with_plane(&state.models_dir, |p| plane_epistemic(p, 5)) {
            slot.record(h);
        }
    }
}

/// `GET /v1/nexus/growth/schedules`.
pub async fn handle_schedules(State(state): State<Arc<RuntimeAppState>>) -> Response {
    let list: Vec<ScheduleInfo> = with_plane(&state.models_dir, |p| {
        p.schedules.values().cloned().collect()
    });
    Json(json!({"schedules": list})).into_response()
}

#[derive(Debug, Deserialize)]
pub struct CancelSchedule {
    pub id: String,
}

/// `POST /v1/nexus/growth/schedules/cancel`.
pub async fn handle_schedule_cancel(
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<CancelSchedule>,
) -> Response {
    let removed = with_plane(&state.models_dir, |p| p.schedules.remove(&req.id));
    match removed {
        Some(s) => {
            if let Some(h) = s.handle {
                h.abort();
            }
            Json(json!({"cancelled": req.id})).into_response()
        }
        None => refuse(StatusCode::NOT_FOUND, "no such schedule"),
    }
}

// ----------------------------------------------------------------------------- CAP-532

/// Body of `POST /v1/nexus/growth/unlearn`. `lineage_or_peer` is the older single-value form.
#[derive(Debug, Default, Deserialize)]
pub struct UnlearnRequest {
    #[serde(default)]
    pub merkle_lineage_hashes: Vec<String>,
    #[serde(default)]
    pub source_doc_ids: Vec<String>,
    #[serde(default)]
    pub peer_pubkeys: Vec<String>,
    pub lineage_or_peer: Option<String>,
}

/// `POST /v1/nexus/growth/unlearn`: lineage revocation over cells, engrams and dataset rows.
pub async fn handle_unlearn(
    State(state): State<Arc<RuntimeAppState>>,
    ep: Option<axum::Extension<crate::xiv_layer::EpistemicSlot>>,
    Json(req): Json<UnlearnRequest>,
) -> Response {
    let t0 = Instant::now();
    let n = req.merkle_lineage_hashes.len() + req.source_doc_ids.len() + req.peer_pubkeys.len();
    if n > 4096
        || req
            .merkle_lineage_hashes
            .iter()
            .chain(&req.source_doc_ids)
            .chain(&req.peer_pubkeys)
            .chain(req.lineage_or_peer.iter())
            .any(|s| s.is_empty() || s.len() > 256)
    {
        return refuse(
            StatusCode::BAD_REQUEST,
            "1..=4096 non-empty ids of <= 256 bytes",
        );
    }
    if n == 0 && req.lineage_or_peer.is_none() {
        return refuse(
            StatusCode::BAD_REQUEST,
            "give merkle_lineage_hashes, source_doc_ids or peer_pubkeys",
        );
    }
    let mut hashes: BTreeSet<String> = req.merkle_lineage_hashes.iter().cloned().collect();
    let mut peers: BTreeSet<String> = req.peer_pubkeys.iter().cloned().collect();
    let docs: BTreeSet<String> = req.source_doc_ids.iter().cloned().collect();
    if let Some(x) = &req.lineage_or_peer {
        hashes.insert(x.clone());
        peers.insert(x.clone());
    }

    // 1. Dataset rows (same lock order as the other ledger routes: ledger first, then the plane).
    let mut ledger = state.dataset_ledger.write().await;
    let before = ledger.rows.len();
    ledger.rows.retain(|id, r| {
        !(hashes.contains(&r.merkle_lineage_hash)
            || peers.contains(&r.origin_peer_pubkey)
            || docs.contains(id)
            || docs.contains(&r.problem_ast_hash))
    });
    let removed_rows = before - ledger.rows.len();
    let merkle_root = ledger.compute_merkle_root();
    drop(ledger);

    // 2. Micro-cells + 3. engram keys, under one plane lock.
    let dir = state.models_dir.clone();
    let res = with_plane(
        &dir,
        |p| -> crate::Result<(Vec<String>, usize, Option<NxDeltaOverlay>)> {
            let hit: Vec<String> = p
                .cells
                .values()
                .filter(|c| {
                    c.lineage.iter().any(|l| hashes.contains(l))
                        || c.source_docs.iter().any(|d| docs.contains(d))
                        || c.peers.iter().any(|k| peers.contains(k))
                })
                .map(|c| c.id.clone())
                .collect();
            for id in &hit {
                crate::xiv_engine::touch_cell(id);
                p.cells.remove(id);
                // Revocation record: the cell's tensor is zeroed in the hash-chained overlay.
                if let Some(ov) = p.overlay.as_mut() {
                    ov.append(id, 0, &vec![0u8; D * D * 4])?;
                }
            }
            p.answers.retain(|a| !hashes.contains(&a.lineage));
            let mut tomb = 0usize;
            let names: Vec<String> = p.packs.keys().cloned().collect();
            for name in names {
                let Some(pack) = p.packs.get_mut(&name) else {
                    continue;
                };
                let keys: Vec<u64> = pack
                    .meta
                    .keys
                    .iter()
                    .filter(|(_, f)| docs.contains(&f.doc_id) || hashes.contains(&f.lineage))
                    .filter_map(|(k, _)| u64::from_str_radix(k, 16).ok())
                    .collect();
                for k in keys {
                    crate::xiv_engine::touch_engram(&format!("{name}#{k:016x}"));
                    if pack.tombstones.insert(k) {
                        tomb += 1;
                    }
                    p.pack_tombstones.entry(name.clone()).or_default().insert(k);
                }
            }
            Ok((
                hit,
                tomb,
                if p.overlay.is_some() {
                    p.overlay.clone()
                } else {
                    None
                },
            ))
        },
    );
    let (unmounted, tombstoned, ov) = match res {
        Ok(x) => x,
        Err(e) => return crate::server::api_error_response(e),
    };
    if let Some(ov) = ov {
        if !unmounted.is_empty() && save_overlay(&dir, &ov).is_err() {
            return refuse(StatusCode::INTERNAL_SERVER_ERROR, "overlay write failed");
        }
    }
    if removed_rows > 0 {
        let _ = state.persist_fourth_mode_state().await;
    }
    record_plane_hop(&state, ep.as_ref());
    Json(json!({
        "removed_rows": removed_rows,
        "merkle_root": merkle_root,
        "unmounted_cells": unmounted,
        "tombstoned_engrams": tombstoned,
        "elapsed_ms": t0.elapsed().as_secs_f64() * 1e3,
        "scope": "dataset-rows+micro-cells+engram-keys",
        "removes_weights": !unmounted.is_empty(),
    }))
    .into_response()
}

// ----------------------------------------------------------------------------- CAP-533

#[derive(Debug, Deserialize)]
pub struct RespondRequest {
    pub prompt: String,
    pub top_k: Option<usize>,
}

/// Word tokens of a text as stable u32 ids (lower-case alphanumeric words).
fn word_tokens(text: &str) -> Vec<u32> {
    text.to_lowercase()
        .split(|c: char| !c.is_alphanumeric())
        .filter(|w| !w.is_empty())
        .map(|w| {
            let h = Sha256::digest(w.as_bytes());
            u32::from_le_bytes([h[0], h[1], h[2], h[3]])
        })
        .collect()
}

/// All 1..=3-word n-gram engram keys of a text.
fn ngram_keys(text: &str) -> Vec<u64> {
    let t = word_tokens(text);
    let mut out = Vec::new();
    for n in 1..=3 {
        for w in t.windows(n) {
            out.push(crate::fourth_mode_iii_v_closure::engram_key(w));
        }
    }
    out
}

fn engram_hits(
    p: &Plane,
    text: &str,
    only: Option<&str>,
) -> Vec<(String, u64, Vec<f32>, FactMeta)> {
    let keys = ngram_keys(text);
    let mut hits = Vec::new();
    for (name, pack) in &p.packs {
        if only.is_some_and(|o| o != name) {
            continue;
        }
        for &k in &keys {
            if pack.tombstones.contains(&k)
                || hits
                    .iter()
                    .any(|h: &(String, u64, Vec<f32>, FactMeta)| h.0 == *name && h.1 == k)
            {
                continue;
            }
            if let Some(i) = pack.find(k) {
                if let Some(m) = pack.meta.keys.get(&format!("{k:016x}")) {
                    hits.push((name.clone(), k, pack.value(i), m.clone()));
                }
            }
        }
    }
    hits
}

/// `POST /v1/nexus/growth/respond`: answer through the plane and record the stack trace.
pub async fn handle_respond(
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<RespondRequest>,
) -> Response {
    if req.prompt.is_empty() || req.prompt.len() > MAX_TEXT {
        return refuse(StatusCode::BAD_REQUEST, "prompt 1..=16384 bytes");
    }
    let k = req.top_k.unwrap_or(5).clamp(1, 64);
    let trace = with_plane(&state.models_dir, |p| {
        if p.cells.is_empty() {
            return None;
        }
        let (answer, acts, x) = plane_answer(&p.cells, &p.answers, &req.prompt);
        let top = p.cells.get(&acts[0].0)?;
        // TracIn (single final checkpoint): influence of training row j on this response is the dot
        // product of the per-example loss gradients, which for a linear cell factorises into
        // (r_j . r_t) * (x_j . x_t), with r = W x - y and y_t = features of the chosen answer.
        let y_t = trigram_features(&answer, D);
        let r_t: Vec<f32> = matvec(&top.weights, &x)
            .iter()
            .zip(&y_t)
            .map(|(a, b)| a - b)
            .collect();
        let mut infl: Vec<(String, f32)> = top
            .rows
            .iter()
            .map(|(id, xj, yj)| {
                let r_j: Vec<f32> = matvec(&top.weights, xj)
                    .iter()
                    .zip(yj)
                    .map(|(a, b)| a - b)
                    .collect();
                let rr: f32 = r_j.iter().zip(&r_t).map(|(a, b)| a * b).sum();
                let xx: f32 = xj.iter().zip(&x).map(|(a, b)| a * b).sum();
                (id.clone(), rr * xx)
            })
            .collect();
        infl.sort_by(|a, b| {
            b.1.abs()
                .partial_cmp(&a.1.abs())
                .unwrap_or(std::cmp::Ordering::Equal)
        });
        p.trace_seq += 1;
        let response_id = format!(
            "resp_{}",
            &sha_hex(&[req.prompt.as_bytes(), &p.trace_seq.to_le_bytes()])[..24]
        );
        let cites = engram_hits(p, &req.prompt, None);
        let uncertainty = cells_bald(&p.cells, &p.answers, &x, k).map(|(m, a, e, kk)| {
            crate::xiv_layer::HopUncertainty {
                mean: m,
                aleatoric: a,
                epistemic: e,
                slices: kk,
                model: "cell-bald",
            }
        });
        for (pk, key, _, _) in &cites {
            crate::xiv_engine::touch_engram(&format!("{pk}#{key:016x}"));
        }
        let t = Trace {
            response_id,
            answer,
            activated_cells: acts.iter().take(k).map(|(id, a, s)| json!({"cell_id": id, "activation": a, "centroid_similarity": s})).collect(),
            engram_citations: cites.iter().map(|(pk, key, _, m)| json!({"pack": pk, "key": format!("{key:016x}"), "key_text": m.key_text, "doc_id": m.doc_id})).collect(),
            tracin: infl.iter().take(k).map(|(id, s)| json!({"row_id": id, "influence": s})).collect(),
            uncertainty,
        };
        if p.traces.len() >= MAX_TRACES {
            p.traces.pop_front();
        }
        p.traces.push_back(t.clone());
        Some(t)
    });
    match trace {
        Some(t) => Json(json!({"response_id": t.response_id, "answer": t.answer})).into_response(),
        None => refuse(
            StatusCode::CONFLICT,
            "no micro-cells are mounted: consolidate first",
        ),
    }
}

/// `GET /v1/nexus/growth/stacktrace/{response_id}`.
pub async fn handle_stacktrace(
    State(state): State<Arc<RuntimeAppState>>,
    ep: Option<axum::Extension<crate::xiv_layer::EpistemicSlot>>,
    AxPath(id): AxPath<String>,
) -> Response {
    if !(id.starts_with("resp_")
        && id.len() <= 64
        && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_'))
    {
        return refuse(StatusCode::BAD_REQUEST, "bad response id");
    }
    match with_plane(&state.models_dir, |p| {
        p.traces.iter().find(|t| t.response_id == id).cloned()
    }) {
        Some(t) => {
            // Profile row 1860: the cell-vote uncertainty of the traced answer.
            if let (Some(axum::Extension(slot)), Some(u)) = (ep.as_ref(), t.uncertainty) {
                slot.record(u);
            }
            for c in &t.activated_cells {
                if let Some(id) = c["cell_id"].as_str() {
                    crate::xiv_engine::touch_cell(id);
                }
            }
            Json(json!(t)).into_response()
        }
        None => refuse(
            StatusCode::NOT_FOUND,
            "no such response (traces keep the last 1024)",
        ),
    }
}

// ----------------------------------------------------------------------------- CAP-557

fn engram_dir(models_dir: &Path) -> PathBuf {
    models_dir.join(".engrams")
}

#[derive(Debug, Deserialize)]
pub struct FactIn {
    pub key: String,
    pub value: String,
    #[serde(default)]
    pub doc_id: String,
    #[serde(default)]
    pub lineage: String,
}

/// Body of `POST /v1/nexus/engrams/build`.
#[derive(Debug, Deserialize)]
pub struct BuildPack {
    pub name: String,
    pub facts: Vec<FactIn>,
    pub d: Option<usize>,
}

/// `POST /v1/nexus/engrams/build`: compiles facts into `<name>.nxengram` (SEG 4) + `.meta.json`.
pub async fn handle_engram_build(
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<BuildPack>,
) -> Response {
    let d = req.d.unwrap_or(64);
    if !valid_name(&req.name)
        || !(1..=1024).contains(&d)
        || req.facts.is_empty()
        || req.facts.len() > 1 << 20
    {
        return refuse(
            StatusCode::BAD_REQUEST,
            "name [a-z0-9._-]{1,64}, d 1..=1024, 1..=1048576 facts",
        );
    }
    if req.facts.iter().any(|f| {
        f.key.is_empty()
            || f.key.len() > 1024
            || f.value.len() > MAX_TEXT
            || f.doc_id.len() > 256
            || f.lineage.len() > 256
    }) {
        return refuse(StatusCode::BAD_REQUEST, "fact field too long");
    }
    let mut entries: BTreeMap<u64, (Vec<f32>, FactMeta)> = BTreeMap::new();
    for f in &req.facts {
        let toks = word_tokens(&f.key);
        if toks.is_empty() || toks.len() > 3 {
            return refuse(StatusCode::BAD_REQUEST, "fact keys are 1..=3 words");
        }
        let k = crate::fourth_mode_iii_v_closure::engram_key(&toks);
        entries.insert(
            k,
            (
                trigram_features(&f.value, d),
                FactMeta {
                    key_text: f.key.clone(),
                    value_text: f.value.clone(),
                    doc_id: f.doc_id.clone(),
                    lineage: f.lineage.clone(),
                },
            ),
        );
    }
    let idx = crate::fourth_mode_iii_v_closure::EngramIndex {
        d,
        keys: entries.keys().copied().collect(),
        values: entries
            .values()
            .flat_map(|(v, _)| v.iter().copied())
            .collect(),
    };
    let seg4 = idx.to_seg4();
    let meta = PackMeta {
        seg4_sha256: hex::encode(Sha256::digest(&seg4)),
        d,
        keys: entries
            .iter()
            .map(|(k, (_, m))| (format!("{k:016x}"), m.clone()))
            .collect(),
    };
    let dir = engram_dir(&state.models_dir);
    let write = || -> std::io::Result<()> {
        std::fs::create_dir_all(&dir)?;
        let tmp = dir.join(format!("{}.nxengram.tmp", req.name));
        std::fs::write(&tmp, &seg4)?;
        std::fs::rename(&tmp, dir.join(format!("{}.nxengram", req.name)))?;
        std::fs::write(
            dir.join(format!("{}.nxengram.meta.json", req.name)),
            serde_json::to_vec(&meta).unwrap_or_default(),
        )
    };
    if write().is_err() {
        return refuse(StatusCode::INTERNAL_SERVER_ERROR, "pack write failed");
    }
    Json(json!({"name": req.name, "keys": idx.keys.len(), "d": d, "bytes": seg4.len(), "seg4_sha256": meta.seg4_sha256})).into_response()
}

#[derive(Debug, Deserialize)]
pub struct PackName {
    pub name: String,
}

/// Maps and verifies a pack file (shared by mount).
fn map_pack(models_dir: &Path, name: &str) -> Result<MountedPack, String> {
    let dir = engram_dir(models_dir);
    let path = dir.join(format!("{name}.nxengram"));
    let meta: PackMeta = serde_json::from_slice(
        &std::fs::read(dir.join(format!("{name}.nxengram.meta.json")))
            .map_err(|_| "no such pack".to_string())?,
    )
    .map_err(|_| "bad pack meta".to_string())?;
    let file = std::fs::File::open(&path).map_err(|_| "no such pack".to_string())?;
    let len = file
        .metadata()
        .map_err(|_| "pack stat failed".to_string())?
        .len();
    if !(20..=MAX_PACK_BYTES).contains(&len) {
        return Err("pack size out of range".into());
    }
    // SECURITY-WARNING: read-only map of a runtime-owned file; re-verified below (see file header).
    let map = unsafe { memmap2::Mmap::map(&file) }.map_err(|_| "map failed".to_string())?;
    // SECURITY: digest check binds the bytes to the meta (CWE-345); then exact layout checks (CWE-125).
    if hex::encode(Sha256::digest(&map[..])) != meta.seg4_sha256 {
        return Err("pack digest does not match its meta (tampered)".into());
    }
    if &map[..8] != b"NXSEG4E1" {
        return Err("bad SEG 4 magic".into());
    }
    let d = u32::from_le_bytes(map[8..12].try_into().unwrap_or([0; 4])) as usize;
    let n = u64::from_le_bytes(map[12..20].try_into().unwrap_or([0; 8])) as usize;
    if d == 0 || d > 1024 || d != meta.d || n > 1 << 26 || map.len() != 20 + n * 8 + n * d * 4 {
        return Err("bad SEG 4 length".into());
    }
    let pack = MountedPack {
        map,
        d,
        n,
        meta,
        tombstones: BTreeSet::new(),
    };
    if (1..n).any(|i| pack.key(i - 1) >= pack.key(i)) {
        return Err("SEG 4 keys must be sorted and unique".into());
    }
    Ok(pack)
}

/// `POST /v1/nexus/engrams/mount`.
pub async fn handle_engram_mount(
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<PackName>,
) -> Response {
    if !valid_name(&req.name) {
        return refuse(StatusCode::BAD_REQUEST, "bad pack name");
    }
    let t0 = Instant::now();
    let mut pack = match map_pack(&state.models_dir, &req.name) {
        Ok(p) => p,
        Err(e) if e == "no such pack" => return refuse(StatusCode::NOT_FOUND, &e),
        Err(e) => return refuse(StatusCode::UNPROCESSABLE_ENTITY, &e),
    };
    let res = with_plane(&state.models_dir, |p| {
        if !p.packs.contains_key(&req.name) && p.packs.len() >= MAX_PACKS {
            return Err(());
        }
        pack.tombstones = p
            .pack_tombstones
            .get(&req.name)
            .cloned()
            .unwrap_or_default();
        let keys = pack.n;
        crate::xiv_engine::touch_engram(&req.name);
        p.packs.insert(req.name.clone(), pack);
        Ok(keys)
    });
    match res {
        Ok(keys) => Json(json!({"mounted": req.name, "keys": keys, "mount_ms": t0.elapsed().as_secs_f64() * 1e3})).into_response(),
        Err(()) => refuse(StatusCode::TOO_MANY_REQUESTS, "at most 16 mounted packs"),
    }
}

/// `POST /v1/nexus/engrams/unmount`.
pub async fn handle_engram_unmount(
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<PackName>,
) -> Response {
    let t0 = Instant::now();
    match with_plane(&state.models_dir, |p| p.packs.remove(&req.name)) {
        Some(_) => {
            Json(json!({"unmounted": req.name, "unmount_ms": t0.elapsed().as_secs_f64() * 1e3}))
                .into_response()
        }
        None => refuse(StatusCode::NOT_FOUND, "pack is not mounted"),
    }
}

/// Body of `POST /v1/nexus/engrams/query`.
#[derive(Debug, Deserialize)]
pub struct EngramQuery {
    pub text: String,
    pub pack: Option<String>,
    /// Hidden state to gate the hits into (length = pack d).
    pub hidden: Option<Vec<f32>>,
    pub gate_bias: Option<f32>,
}

/// `POST /v1/nexus/engrams/query`: n-gram lookup + cross-attention gate.
pub async fn handle_engram_query(
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<EngramQuery>,
) -> Response {
    if req.text.is_empty()
        || req.text.len() > MAX_TEXT
        || req
            .hidden
            .as_ref()
            .is_some_and(|h| h.len() > 1024 || h.iter().any(|v| !v.is_finite()))
        || req.gate_bias.is_some_and(|b| !b.is_finite())
    {
        return refuse(
            StatusCode::BAD_REQUEST,
            "text 1..=16384 bytes, hidden <= 1024 finite values",
        );
    }
    let hits = with_plane(&state.models_dir, |p| {
        engram_hits(p, &req.text, req.pack.as_deref())
    });
    for (pk, k, _, _) in &hits {
        crate::xiv_engine::touch_engram(&format!("{pk}#{k:016x}"));
    }
    let mut fused = serde_json::Value::Null;
    let mut gate = serde_json::Value::Null;
    if let Some(h) = &req.hidden {
        let vals: Vec<&Vec<f32>> = hits
            .iter()
            .filter(|x| x.2.len() == h.len())
            .map(|x| &x.2)
            .collect();
        if !vals.is_empty() {
            // Scaled dot-product attention of the hidden state over the hit values, then a sigmoid gate
            // on the mean attention logit: out = h + g * sum_i a_i v_i.
            let scale = (h.len() as f32).sqrt();
            let logits: Vec<f32> = vals
                .iter()
                .map(|v| v.iter().zip(h).map(|(a, b)| a * b).sum::<f32>() / scale)
                .collect();
            let m = logits.iter().cloned().fold(f32::NEG_INFINITY, f32::max);
            let ex: Vec<f32> = logits.iter().map(|l| (l - m).exp()).collect();
            let z: f32 = ex.iter().sum();
            let g = 1.0
                / (1.0
                    + (-(logits.iter().sum::<f32>() / logits.len() as f32
                        + req.gate_bias.unwrap_or(0.0)))
                    .exp());
            let out: Vec<f32> = (0..h.len())
                .map(|d| h[d] + g * vals.iter().zip(&ex).map(|(v, e)| v[d] * e / z).sum::<f32>())
                .collect();
            fused = json!(out);
            gate = json!(g);
        }
    }
    Json(json!({
        "hits": hits.iter().map(|(pk, k, _, m)| json!({"pack": pk, "key": format!("{k:016x}"), "key_text": m.key_text, "value": m.value_text, "doc_id": m.doc_id})).collect::<Vec<_>>(),
        "gate": gate,
        "fused_hidden": fused,
    }))
    .into_response()
}

// ----------------------------------------------------------------------------- CAP-535

/// One probe of the target domain.
#[derive(Debug, Clone, Deserialize)]
pub struct Probe {
    pub prompt: String,
    /// The teacher output must contain each of these (after trimming).
    #[serde(default)]
    pub must_contain: Vec<String>,
    /// ... and none of these.
    #[serde(default)]
    pub must_not_contain: Vec<String>,
}

/// Body of `POST /v1/nexus/harvest/teacher`.
#[derive(Debug, Clone, Deserialize)]
pub struct HarvestRequest {
    /// Teacher model file in the models folder.
    pub teacher_model: String,
    pub probes: Vec<Probe>,
    /// Optional WebAssembly verifier (hex): no imports, exports `memory` and `verify(len: i32) -> i32`;
    /// the teacher output bytes are written at offset 0 and a non-zero result accepts it.
    pub verifier_wasm_hex: Option<String>,
    pub max_tokens: Option<usize>,
    pub seed: Option<u64>,
    #[serde(default)]
    pub layer: u32,
    /// Domain tag of the `.nxdataset` rows written for accepted traces.
    pub domain: Option<String>,
    pub epochs: Option<usize>,
}

/// Fuel per verifier call (CWE-835: a looping verifier ends with OutOfFuel, which rejects).
pub const VERIFIER_FUEL: u64 = 5_000_000;

/// The deterministic verifier sandbox: wasmi interpreter, no imports, fresh store per call, fuel and
/// memory limits. The same module and input always give the same verdict.
pub struct WasmVerifier {
    engine: wasmi::Engine,
    module: wasmi::Module,
}

struct VLimits(wasmi::StoreLimits);

impl WasmVerifier {
    pub fn compile(wasm: &[u8]) -> crate::Result<Self> {
        let bad = |m: &str| crate::RuntimeError::InvalidInput(format!("verifier: {m}"));
        if wasm.len() > 256 * 1024 {
            return Err(bad("module above 256 KiB"));
        }
        let mut cfg = wasmi::Config::default();
        cfg.consume_fuel(true);
        let engine = wasmi::Engine::new(&cfg);
        // SECURITY: wasmi validates the module (CWE-20); no imports = no host access (NIST CM-7).
        let module =
            wasmi::Module::new(&engine, wasm).map_err(|_| bad("module failed validation"))?;
        if module.imports().next().is_some() {
            return Err(bad("verifiers may not import anything"));
        }
        Ok(Self { engine, module })
    }

    /// Runs `verify(len)` on `output`; Err when the module traps, runs out of fuel or lacks exports.
    pub fn verify(&self, output: &[u8]) -> crate::Result<bool> {
        let bad = |m: &str| crate::RuntimeError::InvalidInput(format!("verifier: {m}"));
        if output.len() > 1 << 20 {
            return Err(bad("output above 1 MiB"));
        }
        let limits = wasmi::StoreLimitsBuilder::new()
            .memory_size(4 << 20)
            .instances(1)
            .tables(1)
            .table_elements(1024)
            .build();
        let mut store = wasmi::Store::new(&self.engine, VLimits(limits));
        store.limiter(|h| &mut h.0);
        store.set_fuel(VERIFIER_FUEL).map_err(|_| bad("fuel"))?;
        let linker: wasmi::Linker<VLimits> = wasmi::Linker::new(&self.engine);
        let inst = linker
            .instantiate_and_start(&mut store, &self.module)
            .map_err(|_| bad("instantiation failed"))?;
        let mem = inst
            .get_memory(&store, "memory")
            .ok_or_else(|| bad("missing export memory"))?;
        // SECURITY: bounds-checked write; a memory smaller than the output is a rejection (CWE-787).
        mem.write(&mut store, 0, output)
            .map_err(|_| bad("output does not fit the verifier memory"))?;
        let f = inst
            .get_typed_func::<i32, i32>(&store, "verify")
            .map_err(|_| bad("missing export verify(i32)->i32"))?;
        let r = f.call(&mut store, output.len() as i32).map_err(|e| {
            if matches!(e.as_trap_code(), Some(wasmi::TrapCode::OutOfFuel)) {
                bad("verifier ran out of fuel")
            } else {
                bad("verifier trapped")
            }
        })?;
        Ok(r != 0)
    }
}

/// `POST /v1/nexus/harvest/teacher`.
pub async fn handle_harvest(
    State(state): State<Arc<RuntimeAppState>>,
    scope: Option<axum::Extension<crate::xiv_layer::TenantScope>>,
    Json(req): Json<HarvestRequest>,
) -> Response {
    // Profile row 1837: with a tenant scope the teacher, the harvested ledger rows and the student cells all stay in the
    // tenant's own folder (own ledger file, own growth plane, engine loaded directly: no shared cache entry).
    let tenant_dir = match &scope {
        Some(axum::Extension(t)) => {
            match crate::xiv_tenant_models::models_dir_for(&state.models_dir, Some(t)) {
                Ok(d) => Some(d),
                Err(e) => return refuse(StatusCode::INTERNAL_SERVER_ERROR, e),
            }
        }
        None => None,
    };
    let mdir = tenant_dir
        .clone()
        .unwrap_or_else(|| state.models_dir.clone());
    let max_tokens = req.max_tokens.unwrap_or(16);
    if req.probes.is_empty()
        || req.probes.len() > 64
        || !(1..=128).contains(&max_tokens)
        || req.layer > 255
    {
        return refuse(
            StatusCode::BAD_REQUEST,
            "1..=64 probes, max_tokens 1..=128, layer <= 255",
        );
    }
    if req.probes.iter().any(|p| {
        p.prompt.is_empty()
            || p.prompt.len() > 4096
            || p.must_contain.len() + p.must_not_contain.len() > 32
            || p.must_contain
                .iter()
                .chain(&p.must_not_contain)
                .any(|s| s.len() > 256)
    }) {
        return refuse(
            StatusCode::BAD_REQUEST,
            "prompts 1..=4096 bytes, <= 32 checks of <= 256 bytes",
        );
    }
    if req.domain.as_ref().is_some_and(|d| !valid_name(d)) {
        return refuse(StatusCode::BAD_REQUEST, "bad domain");
    }
    let verifier = match &req.verifier_wasm_hex {
        Some(h) => match hex::decode(h)
            .map_err(|_| ())
            .and_then(|b| WasmVerifier::compile(&b).map_err(|_| ()))
        {
            Ok(v) => Some(v),
            Err(()) => {
                return refuse(
                    StatusCode::BAD_REQUEST,
                    "verifier module is not valid import-free WebAssembly",
                )
            }
        },
        None => None,
    };
    // SECURITY: model resolved strictly inside the models folder (CWE-22).
    let teacher_path = match crate::server::resolve_model_path(&mdir, &req.teacher_model) {
        Ok(p) => p,
        Err(e) => return crate::server::api_error_response(e),
    };
    let engine = match &tenant_dir {
        None => match state.get_or_load_engine(&req.teacher_model).await {
            Ok(e) => e,
            Err(e) => return crate::server::api_error_response(e),
        },
        // SECURITY: a tenant's teacher is loaded from its own folder and never enters the shared engine cache (CWE-639, NIST SC-4).
        Some(_) => match crate::xiv_engine::spawn_blocking(move || {
            crate::NexusEngine::load_universal(&teacher_path, None)
        })
        .await
        {
            Ok(Ok(e)) => std::sync::Arc::new(e),
            Ok(Err(e)) => return crate::server::api_error_response(e),
            Err(_) => return refuse(StatusCode::INTERNAL_SERVER_ERROR, "teacher load failed"),
        },
    };
    let params = crate::GenParams {
        max_tokens,
        temperature: 0.0,
        top_k: 0,
        top_p: 1.0,
        seed: req.seed.unwrap_or(0),
        ..crate::GenParams::default()
    };
    let probes = req.probes.clone();
    // Teacher runs on a blocking thread: every probe twice (determinism check), then the verifiers.
    let ran = crate::xiv_engine::spawn_blocking(move || -> crate::Result<Vec<serde_json::Value>> {
        let mut out = Vec::new();
        for p in &probes {
            let a = engine.generate(&p.prompt, &params, |_, _| true)?;
            let b = engine.generate(&p.prompt, &params, |_, _| true)?;
            let deterministic = a.token_ids == b.token_ids;
            let text = a.text.trim().to_string();
            let mut reason = String::new();
            if !deterministic {
                reason = "teacher output is not reproducible".into();
            } else if text.is_empty() {
                reason = "empty teacher output".into();
            } else if let Some(m) = p.must_contain.iter().find(|m| !text.contains(m.as_str())) {
                reason = format!("missing required text ({} bytes)", m.len());
            } else if p.must_not_contain.iter().any(|m| text.contains(m.as_str())) {
                reason = "contains forbidden text".into();
            } else if let Some(v) = &verifier {
                match v.verify(text.as_bytes()) {
                    Ok(true) => {}
                    Ok(false) => reason = "rejected by the verifier".into(),
                    Err(e) => reason = e.to_string(),
                }
            }
            out.push(json!({"prompt": p.prompt, "teacher_output": text, "deterministic": deterministic, "verified": reason.is_empty(), "reason": reason}));
        }
        Ok(out)
    })
    .await;
    let results = match ran {
        Ok(Ok(v)) => v,
        Ok(Err(e)) => return crate::server::api_error_response(e),
        Err(_) => return refuse(StatusCode::INTERNAL_SERVER_ERROR, "teacher task failed"),
    };
    // Accepted traces -> verified `.nxdataset` rows (CAP-125: only verifier-passed rows) -> student cells.
    let domain = req.domain.clone().unwrap_or_else(|| "harvest".into());
    let lineage = format!(
        "harvest-{}",
        &sha_hex(&[
            req.teacher_model.as_bytes(),
            &serde_json::to_vec(&results).unwrap_or_default()
        ])[..16]
    );
    let mut items = Vec::new();
    let mut rows = Vec::new();
    for r in results.iter().filter(|r| r["verified"] == true) {
        let prompt = r["prompt"].as_str().unwrap_or_default().to_string();
        let answer = r["teacher_output"].as_str().unwrap_or_default().to_string();
        rows.push((
            prompt.clone(),
            answer.clone(),
            crate::fourth_mode::NxDatasetRow {
                row_id: String::new(),
                domain_tags: vec![domain.clone(), "teacher-harvest".into()],
                problem_ast_hash: sha_hex(&[prompt.as_bytes()]),
                failed_attempt_dpo_negative: None,
                verified_solution_dpo_positive: answer.clone(),
                verifier_proof_hash: sha_hex(&[
                    b"harvest-verifier",
                    req.verifier_wasm_hex
                        .as_deref()
                        .unwrap_or("checks")
                        .as_bytes(),
                    answer.as_bytes(),
                ]),
                origin_trust: crate::fourth_mode::OriginTrustClass::VerifiedSandboxTest,
                surprise_score: 0.0,
                spdx_license: "NOASSERTION".into(),
                merkle_lineage_hash: lineage.clone(),
                origin_peer_pubkey: format!("teacher:{}", req.teacher_model),
            },
        ));
    }
    let item = |id: String, prompt: String, answer: String| TrainItem {
        row_id: id,
        input: prompt,
        answer,
        lineage: lineage.clone(),
        source_doc: req.teacher_model.clone(),
        peer: format!("teacher:{}", req.teacher_model),
    };
    match &tenant_dir {
        None => {
            let mut ledger = state.dataset_ledger.write().await;
            for (prompt, answer, row) in rows {
                match ledger.append_verified_row(row, true) {
                    Ok(id) => items.push(item(id, prompt, answer)),
                    Err(e) => return crate::server::api_error_response(e),
                }
            }
            drop(ledger);
            if !items.is_empty() {
                let _ = state.persist_fourth_mode_state().await;
            }
        }
        Some(dir) => {
            let texts: Vec<(String, String)> = rows
                .iter()
                .map(|(p, a, _)| (p.clone(), a.clone()))
                .collect();
            match crate::xiv_tenant_models::append_rows(
                dir,
                rows.into_iter().map(|(_, _, r)| r).collect(),
            )
            .await
            {
                Ok(ids) => items.extend(
                    ids.into_iter()
                        .zip(texts)
                        .map(|(id, (p, a))| item(id, p, a)),
                ),
                Err(e) => return crate::server::api_error_response(e),
            }
        }
    }
    let mut student = serde_json::Value::Null;
    if items.len() >= 2 {
        let knobs = TrainKnobs {
            layer: req.layer,
            epochs: req.epochs.unwrap_or(400),
            lr: 0.5,
            mitosis_loss: 0.02,
            canary: Vec::new(),
            baseline_pass_rate: 1.0,
            tolerance: 0.0,
        };
        let dir = mdir.clone();
        let it = items.clone();
        student = match crate::xiv_engine::spawn_blocking(move || train_items(&dir, &it, &knobs))
            .await
        {
            Ok(Ok(v)) => v,
            Ok(Err(e)) => return crate::server::api_error_response(e),
            Err(_) => return refuse(StatusCode::INTERNAL_SERVER_ERROR, "student training failed"),
        };
    }
    let harvested = items.len();
    Json(json!({
        "teacher_model": req.teacher_model,
        "probes": results,
        "harvested": harvested,
        "rejected": req.probes.len() - harvested,
        "lineage": lineage,
        "rows_appended": items.iter().map(|i| i.row_id.clone()).collect::<Vec<_>>(),
        "student": student,
        "note": if harvested < 2 { "fewer than 2 accepted traces: rows were written, no student cell was trained" } else { "" },
    }))
    .into_response()
}

// ----------------------------------------------------------------------------- Domain XIV grid: growth extras
//
// `POST /v1/nexus/growth/mitosis`, `/apoptosis`, `/bisect` and `GET /v1/nexus/growth/certificate` (2026-12-08).
// All four run on the same in-memory plane + hash-chained overlay as consolidate/unlearn and are management
// routes (CWE-306). Every request is bounded (<= 256 cells, <= 4096 canary items; CWE-400).

fn cell_id_ok(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}

/// Body of `POST /v1/nexus/growth/mitosis`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MitosisRequest {
    /// Cell to split (needs at least 4 training rows).
    pub cell_id: String,
    /// Training epochs for parent and children (1..=2000, default 400).
    pub epochs: Option<usize>,
    /// Learning rate in (0, 10] (default 0.5).
    pub lr: Option<f32>,
}

/// `POST /v1/nexus/growth/mitosis`: splits one cell into two children that start from the parent's weights and
/// specialise on the two k-means clusters of the parent's rows. The split is kept only when the children fit the
/// rows better than the parent re-trained on all of them (fail closed otherwise); the parent's overlay slot is zeroed.
pub async fn handle_mitosis(
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<MitosisRequest>,
) -> Response {
    if !cell_id_ok(&req.cell_id) {
        return refuse(
            StatusCode::BAD_REQUEST,
            "cell_id must be 1..=64 chars of [A-Za-z0-9._-]",
        );
    }
    let (epochs, lr) = (req.epochs.unwrap_or(400), req.lr.unwrap_or(0.5));
    if !(1..=2000).contains(&epochs) || !(lr.is_finite() && lr > 0.0 && lr <= 10.0) {
        return refuse(StatusCode::BAD_REQUEST, "epochs 1..=2000, lr in (0, 10]");
    }
    let dir = state.models_dir.clone();
    let out = crate::xiv_engine::spawn_blocking(move || -> Result<serde_json::Value, (StatusCode, String)> {
        let cell = with_plane(&dir, |p| p.cells.get(&req.cell_id).cloned()).ok_or((StatusCode::NOT_FOUND, "unknown cell".to_string()))?;
        crate::xiv_engine::touch_cell(&cell.id);
        if cell.rows.len() < 4 {
            return Err((StatusCode::CONFLICT, "a cell needs at least 4 rows to split".into()));
        }
        let xs: Vec<Vec<f32>> = cell.rows.iter().map(|r| r.1.clone()).collect();
        let asg = kmeans2(&xs);
        let pairs: Vec<(Vec<f32>, Vec<f32>)> = cell.rows.iter().map(|r| (r.1.clone(), r.2.clone())).collect();
        let mut trainer = BoundedCellTrainer { budget_bytes: TRAIN_BUDGET_BYTES, peak_bytes: 0 };
        let fail = |e: crate::RuntimeError| (StatusCode::BAD_REQUEST, e.to_string());
        let mut whole = cell.weights.clone();
        let parent_loss = trainer.train_cell(&mut whole, D, D, &pairs, epochs, lr).map_err(fail)?;
        let mut kids = Vec::new();
        let mut weighted = 0f32;
        for c in 0..2 {
            let idx: Vec<usize> = (0..pairs.len()).filter(|i| asg[*i] == c).collect();
            if idx.is_empty() {
                return Err((StatusCode::CONFLICT, "rows do not separate into two clusters".into()));
            }
            let sub: Vec<_> = idx.iter().map(|&i| pairs[i].clone()).collect();
            let mut w = cell.weights.clone();
            let l = trainer.train_cell(&mut w, D, D, &sub, epochs, lr).map_err(fail)?;
            weighted += l * idx.len() as f32 / pairs.len() as f32;
            kids.push((w, idx));
        }
        // SECURITY: refuse a split that does not help (no silent quality loss, CWE-345).
        if weighted > parent_loss {
            return Err((StatusCode::CONFLICT, format!("split refused: children loss {weighted} is above parent loss {parent_loss}")));
        }
        let ids = with_plane(&dir, |p| -> crate::Result<Vec<String>> {
            if p.cells.len() + 1 > MAX_CELLS {
                return Err(crate::RuntimeError::InvalidInput("plane is full (256 cells)".into()));
            }
            p.cells.remove(&cell.id);
            let mut ids = Vec::new();
            let ov = p.overlay.get_or_insert_with(|| NxDeltaOverlay::new(sha_hex(&[b"nexus-growth-plane-v1"])));
            ov.append(&cell.id, 0, &vec![0u8; D * D * 4])?;
            for (n, (w, idx)) in kids.iter().enumerate() {
                let id = format!("cell_l00_k{:03}", p.next_cell + n);
                crate::xiv_engine::touch_cell(&id);
                let members: Vec<&Vec<f32>> = idx.iter().map(|&i| &cell.rows[i].1).collect();
                let child = PlaneCell {
                    id: id.clone(),
                    weights: w.clone(),
                    centroid: centroid(&members),
                    rows: idx.iter().map(|&i| cell.rows[i].clone()).collect(),
                    lineage: cell.lineage.clone(),
                    source_docs: cell.source_docs.clone(),
                    peers: cell.peers.clone(),
                };
                let bytes: Vec<u8> = child.weights.iter().flat_map(|x| x.to_le_bytes()).collect();
                ov.append(&id, 0, &bytes)?;
                p.cells.insert(id.clone(), child);
                ids.push(id);
            }
            p.next_cell += kids.len();
            let snap = ov.clone();
            save_overlay(&dir, &snap)?;
            Ok(ids)
        })
        .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
        Ok(json!({"parent": cell.id, "children": ids, "parent_loss": parent_loss, "children_loss": weighted, "rows": cell.rows.len()}))
    })
    .await;
    match out {
        Ok(Ok(v)) => Json(v).into_response(),
        Ok(Err((s, m))) => refuse(s, &m),
        Err(_) => refuse(StatusCode::INTERNAL_SERVER_ERROR, "mitosis task failed"),
    }
}

/// Body of `POST /v1/nexus/growth/apoptosis`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApoptosisRequest {
    /// Cells chosen as the top activation in at most this many retained traces are dormant (default 0).
    pub max_hits: Option<usize>,
    /// Fewest traces that must be retained before anything is collected (default 8): no evidence, no deletion.
    pub min_traces: Option<usize>,
    /// Report only; change nothing.
    #[serde(default)]
    pub dry_run: bool,
}

/// `POST /v1/nexus/growth/apoptosis`: garbage-collects dormant micro-cells (utility = how often a cell was the top
/// activation in the retained traces). Collected cells are zeroed in the hash-chained overlay. Refuses to act on
/// too little evidence and never empties the plane.
pub async fn handle_apoptosis(
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<ApoptosisRequest>,
) -> Response {
    let (max_hits, min_traces) = (req.max_hits.unwrap_or(0), req.min_traces.unwrap_or(8));
    if max_hits > 1_000_000 || min_traces > MAX_TRACES {
        return refuse(
            StatusCode::BAD_REQUEST,
            "max_hits or min_traces out of range",
        );
    }
    let dir = state.models_dir.clone();
    let res = with_plane(
        &dir,
        |p| -> Result<serde_json::Value, (StatusCode, String)> {
            if p.traces.len() < min_traces {
                return Err((
                    StatusCode::CONFLICT,
                    format!("only {} traces retained, need {min_traces}", p.traces.len()),
                ));
            }
            let mut hits: BTreeMap<String, usize> =
                p.cells.keys().map(|k| (k.clone(), 0)).collect();
            for t in &p.traces {
                if let Some(id) = t
                    .activated_cells
                    .first()
                    .and_then(|a| a["cell_id"].as_str())
                {
                    if let Some(h) = hits.get_mut(id) {
                        *h += 1;
                    }
                }
            }
            let dormant: Vec<String> = hits
                .iter()
                .filter(|(_, h)| **h <= max_hits)
                .map(|(k, _)| k.clone())
                .collect();
            if dormant.len() >= p.cells.len() {
                return Err((
                    StatusCode::CONFLICT,
                    "every cell is dormant: refusing to empty the plane".into(),
                ));
            }
            for id in &dormant {
                crate::xiv_engine::touch_cell(id);
            }
            if !req.dry_run {
                for id in &dormant {
                    p.cells.remove(id);
                    if let Some(ov) = p.overlay.as_mut() {
                        ov.append(id, 0, &vec![0u8; D * D * 4])
                            .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
                    }
                }
                if let Some(o) = p.overlay.clone() {
                    save_overlay(&dir, &o)
                        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
                }
            }
            Ok(
                json!({"collected": dormant, "dry_run": req.dry_run, "cells_left": p.cells.len(), "hits": hits}),
            )
        },
    );
    match res {
        Ok(v) => Json(v).into_response(),
        Err((s, m)) => refuse(s, &m),
    }
}

/// Body of `POST /v1/nexus/growth/bisect`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BisectRequest {
    /// Sealed regression suite the good generation passes and the current one fails.
    pub canary: Vec<CanaryItem>,
    /// Pass rate a generation needs to count as good (default 1.0).
    pub min_pass_rate: Option<f32>,
}

/// `POST /v1/nexus/growth/bisect`: binary search over the overlay's generations (each record is one) for the first
/// generation at which the canary suite stops passing. Generation g = the plane as the first g overlay records left it.
pub async fn handle_bisect(
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<BisectRequest>,
) -> Response {
    if req.canary.is_empty()
        || req.canary.len() > 4096
        || req
            .canary
            .iter()
            .any(|c| c.prompt.len() > MAX_TEXT || c.expect.len() > MAX_TEXT)
    {
        return refuse(
            StatusCode::BAD_REQUEST,
            "canary needs 1..=4096 items of <= 16 KiB",
        );
    }
    let need = req.min_pass_rate.unwrap_or(1.0);
    if !(0.0..=1.0).contains(&need) {
        return refuse(StatusCode::BAD_REQUEST, "min_pass_rate 0..=1");
    }
    let out = with_plane(
        &state.models_dir,
        |p| -> Result<serde_json::Value, (StatusCode, String)> {
            let Some(ov) = p.overlay.as_ref() else {
                return Err((StatusCode::CONFLICT, "no overlay generations yet".into()));
            };
            let n = ov.records.len();
            let rate_at = |g: usize| -> f32 {
                // Rebuild the plane at generation g: latest non-zero record per cell id within the first g records.
                let mut cells: BTreeMap<String, PlaneCell> = BTreeMap::new();
                for r in &ov.records[..g] {
                    if r.bytes.iter().all(|b| *b == 0) {
                        cells.remove(&r.tensor);
                    } else if let Some(base) = p.cells.get(&r.tensor) {
                        let mut c = base.clone();
                        c.weights = r
                            .bytes
                            .as_chunks::<4>()
                            .0
                            .iter()
                            .map(|b| f32::from_le_bytes([b[0], b[1], b[2], b[3]]))
                            .collect();
                        cells.insert(r.tensor.clone(), c);
                    }
                }
                if cells.is_empty() {
                    return 0.0;
                }
                let ok = req
                    .canary
                    .iter()
                    .filter(|c| plane_answer(&cells, &p.answers, &c.prompt).0 == c.expect)
                    .count();
                ok as f32 / req.canary.len() as f32
            };
            let good = |g: usize| rate_at(g) >= need;
            if n == 0 {
                return Err((StatusCode::CONFLICT, "no overlay generations yet".into()));
            }
            if good(n) {
                return Ok(json!({"regression": false, "generations": n, "pass_rate": rate_at(n)}));
            }
            // Invariant: generation `hi` is bad. Generation 0 (empty plane) counts as the good baseline.
            let (mut lo, mut hi, mut probes) = (0usize, n, 0usize);
            while hi - lo > 1 {
                let mid = (lo + hi) / 2;
                probes += 1;
                if good(mid) {
                    lo = mid;
                } else {
                    hi = mid;
                }
            }
            let r = &ov.records[hi - 1];
            Ok(
                json!({"regression": true, "first_bad_generation": hi, "record_hash": r.hash, "tensor": r.tensor, "generations": n, "probes": probes}),
            )
        },
    );
    match out {
        Ok(v) => Json(v).into_response(),
        Err((s, m)) => refuse(s, &m),
    }
}

/// `GET /v1/nexus/growth/certificate`: Ed25519-signed statement of the overlay's hash-chain head (the audit trail of
/// every growth write: consolidate, mitosis, apoptosis, unlearn), with its length and the cells it leaves mounted.
pub async fn handle_certificate(State(state): State<Arc<RuntimeAppState>>) -> Response {
    use ring::signature::{Ed25519KeyPair, KeyPair};
    static KEY: std::sync::OnceLock<Ed25519KeyPair> = std::sync::OnceLock::new();
    let key = KEY.get_or_init(|| {
        let rng = ring::rand::SystemRandom::new();
        // SECURITY: per-process key from the OS CSPRNG (NIST SP 800-57); never written to disk.
        Ed25519KeyPair::from_pkcs8(
            Ed25519KeyPair::generate_pkcs8(&rng)
                .expect("system RNG")
                .as_ref(),
        )
        .expect("fresh key parses")
    });
    let (head, len, cells) = with_plane(&state.models_dir, |p| {
        let head = p
            .overlay
            .as_ref()
            .and_then(|o| o.records.last().map(|r| r.hash.clone()))
            .unwrap_or_else(|| "genesis".into());
        (
            head,
            p.overlay.as_ref().map_or(0, |o| o.records.len()),
            p.cells.keys().cloned().collect::<Vec<_>>(),
        )
    });
    let statement = format!(
        "nexus-growth-certificate-v1\nhead={head}\nrecords={len}\ncells={}",
        cells.join(",")
    );
    let sig = key.sign(statement.as_bytes());
    Json(json!({"statement": statement, "chain_head": head, "records": len, "cells": cells, "signature": hex::encode(sig.as_ref()), "public_key": hex::encode(key.public_key().as_ref())})).into_response()
}

// =============================================================================
// Domain XIV quality 8 (savepoint + cognitive_revert): growth-plane capture and restore.
// The plane is the in-memory side; its files (`.growth`, `.engrams`) are captured by the savepoint host.
// =============================================================================

/// In-memory copy of the growth plane for one models folder (mounted packs are kept by name and re-mapped on restore,
/// because a memory map cannot be cloned).
pub(crate) struct PlaneSave {
    cells: BTreeMap<String, PlaneCell>,
    answers: Vec<Answer>,
    overlay: Option<NxDeltaOverlay>,
    next_cell: usize,
    packs: Vec<String>,
    pack_tombstones: BTreeMap<String, BTreeSet<u64>>,
    traces: VecDeque<Trace>,
    trace_seq: u64,
    schedules: BTreeMap<String, ScheduleInfo>,
}

/// Captures the plane of `models_dir`.
pub(crate) fn plane_save(models_dir: &Path) -> PlaneSave {
    with_plane(models_dir, |p| PlaneSave {
        cells: p.cells.clone(),
        answers: p.answers.clone(),
        overlay: p.overlay.clone(),
        next_cell: p.next_cell,
        packs: p.packs.keys().cloned().collect(),
        pack_tombstones: p.pack_tombstones.clone(),
        traces: p.traces.clone(),
        trace_seq: p.trace_seq,
        schedules: p.schedules.clone(),
    })
}

/// Restores a plane captured by [`plane_save`] (call after the pack files were restored). Packs mounted since are
/// unmounted; packs unmounted since are mapped again from their (restored) files.
pub(crate) fn plane_restore(models_dir: &Path, s: PlaneSave) -> Result<(), String> {
    let mut remap = Vec::new();
    for name in &s.packs {
        let mounted = with_plane(models_dir, |p| p.packs.contains_key(name));
        if !mounted {
            remap.push((name.clone(), map_pack(models_dir, name)?));
        }
    }
    with_plane(models_dir, |p| {
        p.cells = s.cells;
        p.answers = s.answers;
        p.overlay = s.overlay;
        p.next_cell = s.next_cell;
        p.packs.retain(|k, _| s.packs.contains(k));
        for (name, mut pack) in remap {
            pack.tombstones = s.pack_tombstones.get(&name).cloned().unwrap_or_default();
            p.packs.insert(name, pack);
        }
        for (name, pack) in p.packs.iter_mut() {
            pack.tombstones = s.pack_tombstones.get(name).cloned().unwrap_or_default();
        }
        p.pack_tombstones = s.pack_tombstones;
        p.traces = s.traces;
        p.trace_seq = s.trace_seq;
        p.schedules = s.schedules;
    });
    Ok(())
}

/// SHA-256 digest of the plane state (cells with weights, answers, overlay, mounted packs, tombstones, traces, schedules).
pub(crate) fn plane_digest(models_dir: &Path) -> String {
    with_plane(models_dir, |p| {
        let mut h = Sha256::new();
        for (id, c) in &p.cells {
            h.update(id.as_bytes());
            h.update(serde_json::to_vec(c).unwrap_or_default());
        }
        for a in &p.answers {
            h.update(a.text.as_bytes());
            h.update(a.lineage.as_bytes());
        }
        h.update(serde_json::to_vec(&p.overlay).unwrap_or_default());
        h.update(p.next_cell.to_le_bytes());
        for k in p.packs.keys() {
            h.update(k.as_bytes());
        }
        h.update(serde_json::to_vec(&p.pack_tombstones).unwrap_or_default());
        h.update(serde_json::to_vec(&p.traces).unwrap_or_default());
        h.update(p.trace_seq.to_le_bytes());
        h.update(serde_json::to_vec(&p.schedules).unwrap_or_default());
        hex::encode(h.finalize())
    })
}
