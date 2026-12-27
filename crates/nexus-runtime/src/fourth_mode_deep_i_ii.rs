//! **Not connected (PRC-78):** no program, route or page uses this module yet; only its tests or examples do.
// =============================================================================
// Security references in this file: CWE-20, CWE-502, CWE-129, CWE-89, CWE-400, CWE-22 (cited in the comments below).
//
// fourth_mode_deep_i_ii.rs — the ten Domain 1 / Domain 2 deep-grid engines (CAP-1861..3860)
// =============================================================================
// Purpose: the fourth mode encyclopedia's deep expansion lists, per domain, 5 engines x 8 copies x 25
//          columns. This file builds the ten engines of Domain 1 (SafeTensors-NX / Cell-Major) and
//          Domain 2 (slice swarms and sweeps) for the shared harness `fourth_mode_deep_grid.rs`, plus the
//          prefetch column check (column 2) on the nexus-fm-sys io_uring / IoRing ring arena.
//
// Design: every engine is a streaming kernel. `run` consumes input bytes one at a time, updates a
//          fixed-size recurrent state and emits one hex token ("x8a ") per input byte, so chunked runs equal one pass
//          (SSM column) and the saved state fully determines behaviour (savepoint / tenant / receipt).
//          Each engine has real weights (cell-major FFN rows, co-located up/down records, eviction costs,
//          a shared trunk, a ternary-coded tensor, slice priorities, decay rates, rule severities, judge
//          weights, load priorities). `quality(probe)` compares the engine's computation with its stored
//          weights and state against the same computation with weights regenerated from the seed and the
//          initial state, so corrupted weights lower it (canary / quarantine columns).
//          Copies #1..#8 are eight distinct configurations (sizes, horizons, group sizes ...).
//
// Engines (domain, topic):
//   (1,0) CellTile       Cell-Major 4KB FFN micro-cell tiles: rows packed into 4 KiB cells.
//   (1,1) CoLocated      Dual-transposed down-proj row co-locator: up column i and down row i in one record.
//   (1,2) HorizonRing    Horizon-K lookahead ring scheduler: K-deep request queue, Belady-in-window eviction.
//   (1,3) TrunkArena     Shared-trunk zero-duplication M x #B arena: slices are views into one trunk.
//   (1,4) T2Codec        T2_GROUPED ternary + super-weight hybrid codec.
//   (2,0) SweepCursor    Incremental turn-over-turn sweep cursor (priority stride order; SQLite persistence).
//   (2,1) HeatmapCkpt    600-slice cortical coverage heatmap with SHA-256 checkpoints.
//   (2,2) RepoAuditor    Exhaustive single-prompt repo auditor (line-streamed sink rules, per-slice risk).
//   (2,3) QuorumJudge    4-role red / blue / verifier / judge quorum, line-streamed.
//   (2,4) BatchCoalescer Slice-outer / prompt-inner batch I/O coalescer.
//
// Trust boundary: `run`, `quality` and `load_state` take caller bytes. Inputs are bounded (MAX_INPUT);
//          saved state is a fixed binary layout (magic, engine ids, lengths, finite f32s) checked before
//          use (CWE-20, CWE-502: no code-carrying deserialisation); every index is reduced modulo a size
//          so no input can panic an engine (CWE-129). SQLite uses bound parameters only (CWE-89).
// Determinism: weights come from SplitMix64 seeded per copy: reproducible model data, never secrets.
// Dependencies: rusqlite, sha2, hex, nexus-fm-sys (all already nexus-runtime dependencies).
// =============================================================================

use crate::error::{Result, RuntimeError};
use crate::fourth_mode_deep_grid::{deep_cap_id, DeepColumn, DeepConfig, DeepEngine, DeepEvidence};
use std::collections::BTreeMap;

/// Upper bound on bytes accepted by `run` / `quality` (CWE-400).
pub const MAX_INPUT: usize = 1 << 20;
/// One 4 KiB micro-cell.
pub const CELL_BYTES: usize = 4096;
/// f32 values per cell.
pub const CELL_F32: usize = CELL_BYTES / 4;

fn bad(msg: &str) -> RuntimeError {
    RuntimeError::InvalidInput(msg.to_string())
}

/// SplitMix64: deterministic model-data generator (NOT a CSPRNG; never used for keys or nonces).
#[derive(Debug, Clone)]
pub struct SplitMix(u64);

impl SplitMix {
    pub fn new(seed: u64) -> Self {
        Self(seed)
    }
    pub fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
    /// Uniform in [-1, 1).
    pub fn next_f32(&mut self) -> f32 {
        ((self.next_u64() >> 40) as f32 / (1u64 << 24) as f32) * 2.0 - 1.0
    }
}

/// Byte embedding used by the numeric engines: a fixed sinusoid per (byte, dimension).
pub fn emb(b: u8, j: usize) -> f32 {
    ((b as f32 + 1.0) * (j as f32 + 1.0) * 0.618).sin()
}

/// Maps a real value to a byte (128 = 0, saturating).
pub fn quantize(x: f32) -> u8 {
    (x * 64.0 + 128.0).clamp(0.0, 255.0) as u8
}

fn silu(x: f32) -> f32 {
    // Stable sigmoid: no exp overflow for large |x|.
    let s = if x >= 0.0 {
        1.0 / (1.0 + (-x).exp())
    } else {
        let e = x.exp();
        e / (1.0 + e)
    };
    x * s
}

/// 1 - (L2 error / L2 reference), in [0, 1]; 1.0 for identical vectors (also when both are zero).
pub fn rel_quality(got: &[f32], want: &[f32]) -> f64 {
    if got.len() != want.len() {
        return 0.0;
    }
    let num: f64 = got
        .iter()
        .zip(want)
        .map(|(a, b)| ((a - b) as f64).powi(2))
        .sum::<f64>()
        .sqrt();
    if num == 0.0 {
        return 1.0;
    }
    let den: f64 = want
        .iter()
        .map(|b| (*b as f64).powi(2))
        .sum::<f64>()
        .sqrt()
        .max(1e-9);
    (1.0 - num / den).clamp(0.0, 1.0)
}

fn ema(h: &mut [f32], b: u8) {
    for (j, x) in h.iter_mut().enumerate() {
        *x = 0.875 * *x + 0.125 * emb(b, j);
    }
}

// =============================================================================
// The streaming-kernel contract and its DeepEngine wrapper
// =============================================================================

/// One engine's math: configuration, weight initialisation, a per-byte step over a fixed-size state,
/// and the evaluation `quality` compares.
pub trait Kernel {
    fn domain(&self) -> u8;
    fn topic(&self) -> u8;
    fn name(&self) -> &'static str;
    /// Named numeric parameters (they go into the config hash; copies must differ).
    fn params(&self) -> BTreeMap<String, f64>;
    fn init_weights(&self, seed: u64) -> Vec<f32>;
    fn state_dim(&self) -> usize;
    /// Initial recurrent state (default all zeros).
    fn init_state(&self) -> Vec<f32> {
        vec![0.0; self.state_dim()]
    }
    /// Consumes one byte, updates `s` in place, returns the output byte.
    fn step(&self, w: &[f32], s: &mut [f32], b: u8) -> u8;
    /// The engine's result on `probe` from state `s0` with weights `w`.
    fn eval(&self, w: &[f32], s0: &[f32], probe: &[u8]) -> Vec<f32>;
}

/// A deep-grid engine: kernel + config + weights + recurrent state.
pub struct StreamEngine<K: Kernel> {
    pub kernel: K,
    pub config: DeepConfig,
    pub weights: Vec<f32>,
    pub state: Vec<f32>,
}

impl<K: Kernel> StreamEngine<K> {
    pub fn new(kernel: K, copy: u8) -> Self {
        let seed = 0xDEE9_0000_0000
            + ((kernel.domain() as u64) << 16)
            + ((kernel.topic() as u64) << 8)
            + copy as u64;
        let config = DeepConfig {
            copy,
            seed,
            params: kernel.params(),
        };
        let weights = kernel.init_weights(seed);
        let state = kernel.init_state();
        Self {
            kernel,
            config,
            weights,
            state,
        }
    }
    /// Reference weights, regenerated from the seed (independent of the stored copy).
    pub fn reference_weights(&self) -> Vec<f32> {
        self.kernel.init_weights(self.config.seed)
    }
}

const STATE_MAGIC: &[u8; 4] = b"NXDS";

impl<K: Kernel> DeepEngine for StreamEngine<K> {
    fn domain(&self) -> u8 {
        self.kernel.domain()
    }
    fn topic(&self) -> u8 {
        self.kernel.topic()
    }
    fn name(&self) -> &str {
        self.kernel.name()
    }
    fn config(&self) -> &DeepConfig {
        &self.config
    }
    fn run(&mut self, input: &[u8]) -> Result<Vec<u8>> {
        // SECURITY: bounded input (CWE-400).
        if input.len() > MAX_INPUT {
            return Err(bad("deep engine input too large"));
        }
        // Output is a text token stream: each step's output byte as "x" + two lower-case hex digits and a
        // space ("x8a "), so downstream text consumers (Airlock interception, 512-D concept anchors, logs)
        // see one word token per input byte (the "x" keeps tokens from being all-digit numbers, which
        // concept extraction drops). Exactly 4 bytes per input byte, so chunked runs concatenate.
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut out = Vec::with_capacity(4 * input.len());
        for &b in input {
            let o = self.kernel.step(&self.weights, &mut self.state, b);
            out.extend_from_slice(&[b'x', HEX[(o >> 4) as usize], HEX[(o & 15) as usize], b' ']);
        }
        Ok(out)
    }
    /// Layout: "NXDS", domain, topic, copy, 0, n_weights u32, n_state u32, weights f32 LE, state f32 LE.
    fn save_state(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(16 + 4 * (self.weights.len() + self.state.len()));
        out.extend_from_slice(STATE_MAGIC);
        out.extend_from_slice(&[
            self.kernel.domain(),
            self.kernel.topic(),
            self.config.copy,
            0,
        ]);
        out.extend_from_slice(&(self.weights.len() as u32).to_le_bytes());
        out.extend_from_slice(&(self.state.len() as u32).to_le_bytes());
        for x in self.weights.iter().chain(&self.state) {
            out.extend_from_slice(&x.to_le_bytes());
        }
        out
    }
    fn load_state(&mut self, b: &[u8]) -> Result<()> {
        // SECURITY: validate the whole blob before touching the engine (CWE-20, CWE-502).
        if b.len() < 16
            || &b[..4] != STATE_MAGIC
            || b[4] != self.kernel.domain()
            || b[5] != self.kernel.topic()
            || b[6] != self.config.copy
        {
            return Err(bad("state blob is not for this engine"));
        }
        let nw = u32::from_le_bytes([b[8], b[9], b[10], b[11]]) as usize;
        let ns = u32::from_le_bytes([b[12], b[13], b[14], b[15]]) as usize;
        if nw != self.weights.len() || ns != self.state.len() || b.len() != 16 + 4 * (nw + ns) {
            return Err(bad("state shape does not match this engine"));
        }
        let v: Vec<f32> = b[16..]
            .as_chunks::<4>()
            .0
            .iter()
            .map(|c| f32::from_le_bytes([c[0], c[1], c[2], c[3]]))
            .collect();
        if v.iter().any(|x| !x.is_finite()) {
            return Err(bad("non-finite value in state"));
        }
        self.weights.copy_from_slice(&v[..nw]);
        self.state.copy_from_slice(&v[nw..]);
        Ok(())
    }
    fn quality(&mut self, probe: &[u8]) -> Result<f64> {
        if probe.len() > MAX_INPUT {
            return Err(bad("probe too large"));
        }
        let got = self.kernel.eval(&self.weights, &self.state, probe);
        let want = self
            .kernel
            .eval(&self.reference_weights(), &self.kernel.init_state(), probe);
        Ok(rel_quality(&got, &want))
    }
    fn weights_mut(&mut self) -> Option<&mut Vec<f32>> {
        Some(&mut self.weights)
    }
    fn recurrent_state_mut(&mut self) -> Option<&mut Vec<f32>> {
        Some(&mut self.state)
    }
}

// =============================================================================
// (1,0) Cell-Major 4KB FFN micro-cell tile engine
// =============================================================================

/// y = W h with W (d_out x d_in) stored cell-major: `rows_per_cell = CELL_F32 / d_in` consecutive rows
/// per 4 KiB cell, cells padded to exactly 1024 f32, so one cell is the unit a pager fetches. State h is
/// an EMA of byte embeddings; each byte emits row `b mod d_out` of W h.
#[derive(Debug, Clone)]
pub struct CellTile {
    pub d_in: usize,
    pub d_out: usize,
}

impl CellTile {
    pub fn for_copy(copy: u8) -> Self {
        let d_in = [64usize, 96, 128, 160, 192, 256, 320, 512][(copy as usize - 1) % 8];
        Self {
            d_in,
            d_out: 32 + 8 * copy as usize,
        }
    }
    pub fn rows_per_cell(&self) -> usize {
        (CELL_F32 / self.d_in).max(1)
    }
    pub fn n_cells(&self) -> usize {
        self.d_out.div_ceil(self.rows_per_cell())
    }
    fn row_base(&self, r: usize) -> usize {
        let rpc = self.rows_per_cell();
        (r / rpc) * CELL_F32 + (r % rpc) * self.d_in
    }
    /// Row `r` of W, read from its cell.
    pub fn row<'a>(&self, w: &'a [f32], r: usize) -> &'a [f32] {
        let base = self.row_base(r);
        &w[base..base + self.d_in]
    }
    /// Full cell-major matvec.
    pub fn matvec(&self, w: &[f32], h: &[f32]) -> Vec<f32> {
        (0..self.d_out)
            .map(|r| self.row(w, r).iter().zip(h).map(|(a, b)| a * b).sum())
            .collect()
    }
}

impl Kernel for CellTile {
    fn domain(&self) -> u8 {
        1
    }
    fn topic(&self) -> u8 {
        0
    }
    fn name(&self) -> &'static str {
        "Cell-Major 4KB FFN Micro-Cell Tile Engine"
    }
    fn params(&self) -> BTreeMap<String, f64> {
        BTreeMap::from([
            ("d_in".into(), self.d_in as f64),
            ("d_out".into(), self.d_out as f64),
            ("cell_bytes".into(), CELL_BYTES as f64),
        ])
    }
    fn init_weights(&self, seed: u64) -> Vec<f32> {
        let mut r = SplitMix::new(seed);
        let mut w = vec![0f32; self.n_cells() * CELL_F32];
        let s = 1.0 / (self.d_in as f32).sqrt();
        for row in 0..self.d_out {
            let base = self.row_base(row);
            for x in &mut w[base..base + self.d_in] {
                *x = r.next_f32() * s;
            }
        }
        w
    }
    fn state_dim(&self) -> usize {
        self.d_in
    }
    fn step(&self, w: &[f32], s: &mut [f32], b: u8) -> u8 {
        ema(s, b);
        quantize(
            self.row(w, b as usize % self.d_out)
                .iter()
                .zip(s.iter())
                .map(|(a, x)| a * x)
                .sum(),
        )
    }
    fn eval(&self, w: &[f32], s0: &[f32], probe: &[u8]) -> Vec<f32> {
        let mut h = s0.to_vec();
        for &b in probe {
            ema(&mut h, b);
        }
        self.matvec(w, &h)
    }
}

// =============================================================================
// (1,1) Dual-transposed down-proj row co-locator
// =============================================================================

/// FFN y = Wd silu(Wu h) where hidden unit i stores its up-proj column and down-proj row side by side
/// (`w[i] = [up_i | down_i]`, 2 * d_model f32), so evaluating unit i reads one contiguous record.
#[derive(Debug, Clone)]
pub struct CoLocated {
    pub d_model: usize,
    pub d_ff: usize,
}

impl CoLocated {
    pub fn for_copy(copy: u8) -> Self {
        let d_model = [16usize, 24, 32, 40, 48, 56, 64, 96][(copy as usize - 1) % 8];
        Self {
            d_model,
            d_ff: d_model * 2 + 4 * copy as usize,
        }
    }
    pub fn forward(&self, w: &[f32], h: &[f32]) -> Vec<f32> {
        let d = self.d_model;
        let mut y = vec![0f32; d];
        for rec in w.chunks_exact(2 * d) {
            let (up, down) = rec.split_at(d);
            let a = silu(up.iter().zip(h).map(|(x, y)| x * y).sum());
            for (yo, dv) in y.iter_mut().zip(down) {
                *yo += a * dv;
            }
        }
        y
    }
    /// Reference with SEPARATE Wu (d_ff x d) and transposed Wd (d x d_ff) matrices, for tests.
    pub fn forward_split(&self, w: &[f32], h: &[f32]) -> Vec<f32> {
        let d = self.d_model;
        let mut wu = vec![0f32; self.d_ff * d];
        let mut wd = vec![0f32; d * self.d_ff];
        for i in 0..self.d_ff {
            for j in 0..d {
                wu[i * d + j] = w[i * 2 * d + j];
                wd[j * self.d_ff + i] = w[i * 2 * d + d + j];
            }
        }
        let a: Vec<f32> = (0..self.d_ff)
            .map(|i| silu((0..d).map(|j| wu[i * d + j] * h[j]).sum()))
            .collect();
        (0..d)
            .map(|j| (0..self.d_ff).map(|i| wd[j * self.d_ff + i] * a[i]).sum())
            .collect()
    }
}

impl Kernel for CoLocated {
    fn domain(&self) -> u8 {
        1
    }
    fn topic(&self) -> u8 {
        1
    }
    fn name(&self) -> &'static str {
        "Dual-Transposed Down-Proj Row Co-Locator"
    }
    fn params(&self) -> BTreeMap<String, f64> {
        BTreeMap::from([
            ("d_model".into(), self.d_model as f64),
            ("d_ff".into(), self.d_ff as f64),
        ])
    }
    fn init_weights(&self, seed: u64) -> Vec<f32> {
        let mut r = SplitMix::new(seed);
        let s = 1.0 / (self.d_model as f32).sqrt();
        (0..self.d_ff * 2 * self.d_model)
            .map(|_| r.next_f32() * s)
            .collect()
    }
    fn state_dim(&self) -> usize {
        self.d_model
    }
    fn step(&self, w: &[f32], s: &mut [f32], b: u8) -> u8 {
        ema(s, b);
        quantize(self.forward(w, s)[b as usize % self.d_model])
    }
    fn eval(&self, w: &[f32], s0: &[f32], probe: &[u8]) -> Vec<f32> {
        let mut h = s0.to_vec();
        for &b in probe {
            ema(&mut h, b);
        }
        self.forward(w, &h)
    }
}

// =============================================================================
// (1,2) Horizon-K lookahead ring scheduler
// =============================================================================

/// Requests (cell id = byte mod n_cells) enter a K-deep queue; when the queue is full the oldest request
/// is served: a hit if its cell is resident in the ring of `slots` buffers, else a demand load. The DMA
/// budget is one load per step, so only a hit leaves room to prefetch the nearest queued (future) cell
/// that is not resident; every load evicts the resident cell with the
/// largest `cost[c] * distance-to-next-use` inside the horizon (Belady within the window, weighted by
/// learned per-cell costs). Output per input: `served_cell << 2 | 1` on a hit, `served_cell << 2` on a
/// miss, 2 while the queue is still filling.
/// State: [slots resident ids (-1 empty) | K queued ids (-1 empty) | queued count | hits | misses].
#[derive(Debug, Clone)]
pub struct HorizonRing {
    pub horizon: usize,
    pub slots: usize,
    pub n_cells: usize,
}

impl HorizonRing {
    pub fn for_copy(copy: u8) -> Self {
        let c = copy as usize;
        // The ring is smaller than the lookahead window, so eviction choices matter.
        Self {
            horizon: 5 + c,
            slots: 3 + c / 3,
            n_cells: 8 + 3 * c,
        }
    }
    fn victim(&self, w: &[f32], resident: &[f32], queue: &[i64], protect: &[i64]) -> Option<usize> {
        let mut best: Option<(usize, f32)> = None;
        for (i, &c) in resident.iter().enumerate() {
            if c < 0.0 {
                return Some(i); // free slot
            }
            let c = c as i64;
            if protect.contains(&c) {
                continue;
            }
            let dist = queue
                .iter()
                .position(|&q| q == c)
                .map(|p| p + 1)
                .unwrap_or(self.horizon + 1) as f32;
            let score = w[c as usize % self.n_cells] * dist;
            if best.is_none_or(|(_, s)| score > s) {
                best = Some((i, score));
            }
        }
        best.map(|b| b.0)
    }
}

impl Kernel for HorizonRing {
    fn domain(&self) -> u8 {
        1
    }
    fn topic(&self) -> u8 {
        2
    }
    fn name(&self) -> &'static str {
        "Horizon-K Lookahead NVMe DMA Ring Scheduler"
    }
    fn params(&self) -> BTreeMap<String, f64> {
        BTreeMap::from([
            ("horizon".into(), self.horizon as f64),
            ("slots".into(), self.slots as f64),
            ("n_cells".into(), self.n_cells as f64),
        ])
    }
    fn init_weights(&self, seed: u64) -> Vec<f32> {
        let mut r = SplitMix::new(seed);
        (0..self.n_cells)
            .map(|_| 1.0 + 0.05 * r.next_f32())
            .collect()
    }
    fn state_dim(&self) -> usize {
        self.slots + self.horizon + 3
    }
    fn init_state(&self) -> Vec<f32> {
        let mut s = vec![-1f32; self.state_dim()];
        let n = s.len();
        s[n - 3..].fill(0.0);
        s
    }
    fn step(&self, w: &[f32], s: &mut [f32], b: u8) -> u8 {
        let (k, sl) = (self.horizon, self.slots);
        let qn = (s[sl + k].max(0.0) as usize).min(k);
        let mut queue: Vec<i64> = s[sl..sl + qn].iter().map(|x| *x as i64).collect();
        queue.push((b as usize % self.n_cells) as i64);
        let mut out = 2u8;
        if queue.len() > k - 1 {
            let a = queue.remove(0);
            if s[..sl].contains(&(a as f32)) {
                s[sl + k + 1] += 1.0;
                out = ((a as u8) << 2) | 1;
            } else {
                s[sl + k + 2] += 1.0;
                out = (a as u8) << 2;
                if let Some(v) = self.victim(w, &s[..sl], &queue, &[]) {
                    s[v] = a as f32;
                }
            }
            // DMA budget: one load per step. A hit leaves the budget for ONE prefetch of the nearest queued
            // cell that is not resident; a miss spends it on the demand load.
            if out & 1 == 1 {
                if let Some(&c) = queue.iter().find(|c| !s[..sl].contains(&(**c as f32))) {
                    if let Some(v) = self.victim(w, &s[..sl], &queue, &[c]) {
                        s[v] = c as f32;
                    }
                }
            }
        }
        for (i, slot) in s[sl..sl + k].iter_mut().enumerate() {
            *slot = queue.get(i).map(|&x| x as f32).unwrap_or(-1.0);
        }
        s[sl + k] = queue.len() as f32;
        out
    }
    fn eval(&self, w: &[f32], s0: &[f32], probe: &[u8]) -> Vec<f32> {
        let mut s = s0.to_vec();
        // Hit (1) / miss (0) / filling (2) flags: what the scheduling policy controls.
        probe
            .iter()
            .map(|&b| match self.step(w, &mut s, b) {
                2 => 2.0,
                o => (o & 1) as f32,
            })
            .collect()
    }
}

// =============================================================================
// (1,3) Shared-trunk zero-duplication M x #B arena
// =============================================================================

/// One trunk tensor shared by M mounted slices plus each slice's own cells. Weights layout:
/// [trunk | own cells of slice 0 | ... | slice M-1]. Slices are views (offsets) into that one allocation;
/// the trunk is never copied per slice (`resident_bytes` vs `naive_bytes`). Each byte scores slice
/// `b mod M` against the EMA state.
#[derive(Debug, Clone)]
pub struct TrunkArena {
    pub m: usize,
    pub trunk_len: usize,
    pub own: usize,
    pub dim: usize,
}

impl TrunkArena {
    pub fn for_copy(copy: u8) -> Self {
        let c = copy as usize;
        Self {
            m: 1 + c,
            trunk_len: 128 * c,
            own: 8 + 4 * c,
            dim: 32,
        }
    }
    /// Slice view: (shared trunk, own cells), both borrowed from the one weights allocation.
    pub fn view<'a>(&self, w: &'a [f32], s: usize) -> (&'a [f32], &'a [f32]) {
        let o = self.trunk_len + s * self.own;
        (&w[..self.trunk_len], &w[o..o + self.own])
    }
    pub fn score(&self, w: &[f32], s: usize, h: &[f32]) -> f32 {
        let (t, o) = self.view(w, s);
        let a: f32 = t
            .iter()
            .enumerate()
            .map(|(j, x)| x * h[j % self.dim])
            .sum::<f32>()
            / self.trunk_len.max(1) as f32;
        let b: f32 = o
            .iter()
            .enumerate()
            .map(|(j, x)| x * h[j % self.dim])
            .sum::<f32>()
            / self.own.max(1) as f32;
        a + b
    }
    pub fn resident_bytes(&self) -> usize {
        4 * (self.trunk_len + self.m * self.own)
    }
    pub fn naive_bytes(&self) -> usize {
        4 * self.m * (self.trunk_len + self.own)
    }
}

impl Kernel for TrunkArena {
    fn domain(&self) -> u8 {
        1
    }
    fn topic(&self) -> u8 {
        3
    }
    fn name(&self) -> &'static str {
        "Shared-Trunk Zero-Duplication M x #B Arena"
    }
    fn params(&self) -> BTreeMap<String, f64> {
        BTreeMap::from([
            ("m".into(), self.m as f64),
            ("trunk_len".into(), self.trunk_len as f64),
            ("own".into(), self.own as f64),
        ])
    }
    fn init_weights(&self, seed: u64) -> Vec<f32> {
        let mut r = SplitMix::new(seed);
        (0..self.trunk_len + self.m * self.own)
            .map(|_| r.next_f32())
            .collect()
    }
    fn state_dim(&self) -> usize {
        self.dim
    }
    fn step(&self, w: &[f32], s: &mut [f32], b: u8) -> u8 {
        ema(s, b);
        quantize(4.0 * self.score(w, b as usize % self.m, s))
    }
    fn eval(&self, w: &[f32], s0: &[f32], probe: &[u8]) -> Vec<f32> {
        let mut h = s0.to_vec();
        for &b in probe {
            ema(&mut h, b);
        }
        (0..self.m).map(|s| self.score(w, s, &h)).collect()
    }
}

// =============================================================================
// (1,4) T2_GROUPED ternary + super-weight hybrid codec
// =============================================================================

/// Encoded tensor: per-group scale, 2-bit trits (0 -> 0, 1 -> +1, 2 -> -1), exact super weights.
#[derive(Debug, Clone, PartialEq)]
pub struct T2Encoded {
    pub n: usize,
    pub group: usize,
    pub scales: Vec<f32>,
    pub trits: Vec<u8>,
    pub supers: Vec<(u32, f32)>,
}

/// Groups of `group` values become ternary with one scale (mean |w| of the group's normal values,
/// threshold 0.5 x scale); values with |w| > `super_k` x RMS stay exact as super weights. Each byte emits
/// a dot product of the DECODED tensor with the EMA state.
#[derive(Debug, Clone)]
pub struct T2Codec {
    pub n: usize,
    pub group: usize,
    pub super_k: f32,
}

impl T2Codec {
    pub fn for_copy(copy: u8) -> Self {
        let group = [16usize, 24, 32, 48, 64, 96, 128, 160][(copy as usize - 1) % 8];
        Self {
            n: group * 12,
            group,
            super_k: 2.0 + 0.25 * copy as f32,
        }
    }
    pub fn encode(&self, w: &[f32]) -> T2Encoded {
        let n = w.len();
        let rms = (w.iter().map(|x| x * x).sum::<f32>() / n.max(1) as f32).sqrt();
        let is_super = |x: f32| rms > 0.0 && x.abs() > self.super_k * rms;
        let supers: Vec<(u32, f32)> = w
            .iter()
            .enumerate()
            .filter(|(_, x)| is_super(**x))
            .map(|(i, x)| (i as u32, *x))
            .collect();
        let mut scales = Vec::new();
        let mut trits = vec![0u8; n.div_ceil(4)];
        for (g, chunk) in w.chunks(self.group).enumerate() {
            let normal: Vec<f32> = chunk
                .iter()
                .filter(|x| !is_super(**x))
                .map(|x| x.abs())
                .collect();
            let scale = if normal.is_empty() {
                0.0
            } else {
                normal.iter().sum::<f32>() / normal.len() as f32
            };
            scales.push(scale);
            for (j, x) in chunk.iter().enumerate() {
                if is_super(*x) {
                    continue;
                }
                let i = g * self.group + j;
                let t: u8 = if *x > 0.5 * scale {
                    1
                } else if *x < -0.5 * scale {
                    2
                } else {
                    0
                };
                trits[i / 4] |= t << ((i % 4) * 2);
            }
        }
        T2Encoded {
            n,
            group: self.group,
            scales,
            trits,
            supers,
        }
    }
    pub fn decode(e: &T2Encoded) -> Result<Vec<f32>> {
        if e.group == 0
            || e.scales.len() != e.n.div_ceil(e.group)
            || e.trits.len() != e.n.div_ceil(4)
        {
            return Err(bad("malformed T2 block"));
        }
        let mut out: Vec<f32> = (0..e.n)
            .map(|i| match (e.trits[i / 4] >> ((i % 4) * 2)) & 3 {
                1 => e.scales[i / e.group],
                2 => -e.scales[i / e.group],
                _ => 0.0,
            })
            .collect();
        for &(i, v) in &e.supers {
            *out.get_mut(i as usize)
                .ok_or_else(|| bad("super weight index out of range"))? = v;
        }
        Ok(out)
    }
    /// Encoded size in bytes (scales + trits + 8 B per super weight).
    pub fn encoded_bytes(e: &T2Encoded) -> usize {
        4 * e.scales.len() + e.trits.len() + 8 * e.supers.len()
    }
    fn decoded(&self, w: &[f32]) -> Vec<f32> {
        Self::decode(&self.encode(w)).unwrap_or_else(|_| vec![0.0; w.len()])
    }
}

impl Kernel for T2Codec {
    fn domain(&self) -> u8 {
        1
    }
    fn topic(&self) -> u8 {
        4
    }
    fn name(&self) -> &'static str {
        "T2_GROUPED Ternary & Super-Weight Hybrid Codec"
    }
    fn params(&self) -> BTreeMap<String, f64> {
        BTreeMap::from([
            ("n".into(), self.n as f64),
            ("group".into(), self.group as f64),
            ("super_k".into(), self.super_k as f64),
        ])
    }
    fn init_weights(&self, seed: u64) -> Vec<f32> {
        let mut r = SplitMix::new(seed);
        // Mostly small weights with a few large "super weights", as in real LLM tensors.
        (0..self.n)
            .map(|i| {
                if i % 53 == 11 {
                    8.0 * r.next_f32().signum()
                } else {
                    r.next_f32()
                }
            })
            .collect()
    }
    fn state_dim(&self) -> usize {
        16
    }
    fn step(&self, w: &[f32], s: &mut [f32], b: u8) -> u8 {
        ema(s, b);
        let d = self.decoded(w);
        let base = b as usize * 16;
        quantize(
            s.iter()
                .enumerate()
                .map(|(j, x)| x * d[(base + j) % self.n])
                .sum::<f32>()
                / 4.0,
        )
    }
    fn eval(&self, w: &[f32], s0: &[f32], probe: &[u8]) -> Vec<f32> {
        let mut h = s0.to_vec();
        for &b in probe {
            ema(&mut h, b);
        }
        let d = self.decoded(w);
        (0..16)
            .map(|r| {
                h.iter()
                    .enumerate()
                    .map(|(j, x)| x * d[(r * 16 + j) % self.n])
                    .sum()
            })
            .collect()
    }
}

// =============================================================================
// (2,0) Incremental turn-over-turn sweep cursor (stride optimizer + SQLite persistence)
// =============================================================================

/// Each input byte is one turn: the cursor mounts the next `m` slices of the stride order (slices sorted
/// by learned priority, highest first), marks them visited and folds the byte into an 8-float SSM state.
/// The turn's byte sets the stride: an odd byte (a "novel" prompt) skips one extra group of `m` slices.
/// Output: the first slice mounted this turn (mod 256). State: [position | visited bitmap n | ssm 8].
#[derive(Debug, Clone)]
pub struct SweepCursor {
    pub n: usize,
    pub m: usize,
}

impl SweepCursor {
    pub fn for_copy(copy: u8) -> Self {
        let n = [600usize, 480, 360, 300, 240, 200, 120, 96][(copy as usize - 1) % 8];
        Self {
            n,
            m: copy as usize,
        }
    }
    pub fn order(&self, w: &[f32]) -> Vec<usize> {
        let mut o: Vec<usize> = (0..self.n).collect();
        o.sort_by(|a, b| w[*b].total_cmp(&w[*a]).then(a.cmp(b)));
        o
    }
    /// Stores a cursor state blob as a new row (bound parameters only, CWE-89).
    pub fn persist(con: &rusqlite::Connection, sweep: &str, state: &[u8]) -> Result<i64> {
        con.execute("CREATE TABLE IF NOT EXISTS sweep_cursor(id INTEGER PRIMARY KEY AUTOINCREMENT, sweep TEXT NOT NULL, state BLOB NOT NULL)", [])
            .map_err(|e| bad(&format!("sqlite: {e}")))?;
        con.execute(
            "INSERT INTO sweep_cursor(sweep, state) VALUES (?1, ?2)",
            rusqlite::params![sweep, state],
        )
        .map_err(|e| bad(&format!("sqlite: {e}")))?;
        Ok(con.last_insert_rowid())
    }
    /// Latest stored cursor state of `sweep`.
    pub fn resume(con: &rusqlite::Connection, sweep: &str) -> Result<Vec<u8>> {
        con.query_row(
            "SELECT state FROM sweep_cursor WHERE sweep = ?1 ORDER BY id DESC LIMIT 1",
            rusqlite::params![sweep],
            |r| r.get(0),
        )
        .map_err(|e| bad(&format!("sqlite: {e}")))
    }
}

impl Kernel for SweepCursor {
    fn domain(&self) -> u8 {
        2
    }
    fn topic(&self) -> u8 {
        0
    }
    fn name(&self) -> &'static str {
        "Incremental Turn-Over-Turn SQLite Sweep Cursor"
    }
    fn params(&self) -> BTreeMap<String, f64> {
        BTreeMap::from([
            ("n_slices".into(), self.n as f64),
            ("m".into(), self.m as f64),
        ])
    }
    fn init_weights(&self, seed: u64) -> Vec<f32> {
        let mut r = SplitMix::new(seed);
        (0..self.n).map(|_| r.next_f32()).collect()
    }
    fn state_dim(&self) -> usize {
        1 + self.n + 8
    }
    fn step(&self, w: &[f32], s: &mut [f32], b: u8) -> u8 {
        let order = self.order(w);
        let pos = (s[0].max(0.0) as usize) % self.n;
        let first = order[pos];
        for i in 0..self.m {
            s[1 + order[(pos + i) % self.n]] = 1.0;
        }
        s[0] = ((pos + self.m * (1 + (b as usize & 1))) % self.n) as f32;
        for (i, h) in s[1 + self.n..].iter_mut().enumerate() {
            *h = 0.92 * *h + 0.08 * emb(b, i);
        }
        (first % 256) as u8
    }
    fn eval(&self, w: &[f32], s0: &[f32], probe: &[u8]) -> Vec<f32> {
        let mut s = s0.to_vec();
        let mut v: Vec<f32> = probe
            .iter()
            .map(|&b| self.step(w, &mut s, b) as f32)
            .collect();
        v.extend_from_slice(&s[1..1 + self.n]);
        v
    }
}

// =============================================================================
// (2,1) 600-slice cortical coverage heatmap & checkpoint engine
// =============================================================================

/// Per-slice heat with learned decay: each byte decays every slice by `0.5 + 0.49 tanh(w_s)` and adds 1
/// to slice `(b * stride + turn) mod n`. Output: covered fraction (heat > 0.5) as a byte. `checkpoint`
/// packs the coverage bitmap with its SHA-256 for resumable sweeps.
#[derive(Debug, Clone)]
pub struct HeatmapCkpt {
    pub n: usize,
    pub stride: usize,
}

impl HeatmapCkpt {
    pub fn for_copy(copy: u8) -> Self {
        Self {
            n: 600 - 40 * (copy as usize - 1),
            stride: [7usize, 11, 13, 17, 19, 23, 29, 31][(copy as usize - 1) % 8],
        }
    }
    /// Coverage checkpoint: (bitmap bytes, SHA-256 hex of them).
    pub fn checkpoint(&self, s: &[f32]) -> (Vec<u8>, String) {
        use sha2::{Digest, Sha256};
        let mut bits = vec![0u8; self.n.div_ceil(8)];
        for (i, h) in s[1..1 + self.n].iter().enumerate() {
            if *h > 0.5 {
                bits[i / 8] |= 1 << (i % 8);
            }
        }
        let d = hex::encode(Sha256::digest(&bits));
        (bits, d)
    }
}

impl Kernel for HeatmapCkpt {
    fn domain(&self) -> u8 {
        2
    }
    fn topic(&self) -> u8 {
        1
    }
    fn name(&self) -> &'static str {
        "600-Slice Cortical Coverage Heatmap & Checkpoint Engine"
    }
    fn params(&self) -> BTreeMap<String, f64> {
        BTreeMap::from([
            ("n_slices".into(), self.n as f64),
            ("stride".into(), self.stride as f64),
        ])
    }
    fn init_weights(&self, seed: u64) -> Vec<f32> {
        let mut r = SplitMix::new(seed);
        (0..self.n).map(|_| 1.5 + 0.5 * r.next_f32()).collect()
    }
    fn state_dim(&self) -> usize {
        1 + self.n
    }
    fn step(&self, w: &[f32], s: &mut [f32], b: u8) -> u8 {
        let turn = s[0].max(0.0) as usize;
        for (h, wi) in s[1..].iter_mut().zip(w) {
            *h *= 0.5 + 0.49 * wi.tanh();
        }
        s[1 + (b as usize * self.stride + turn) % self.n] += 1.0;
        s[0] = ((turn + 1) % (self.n * 1000)) as f32;
        let covered = s[1..].iter().filter(|h| **h > 0.5).count();
        (covered * 255 / self.n) as u8
    }
    fn eval(&self, w: &[f32], s0: &[f32], probe: &[u8]) -> Vec<f32> {
        let mut s = s0.to_vec();
        for &b in probe {
            self.step(w, &mut s, b);
        }
        s[1..].to_vec()
    }
}

// =============================================================================
// Line-streaming helper for the two text engines
// =============================================================================

/// Line buffer kept in the recurrent state: [len | LINE_CAP byte codes]. Bytes past LINE_CAP are dropped
/// (the same way in chunked and whole runs).
pub const LINE_CAP: usize = 160;

fn push_line(s: &mut [f32], b: u8) -> Option<String> {
    let len = (s[0].max(0.0) as usize).min(LINE_CAP);
    if b == b'\n' {
        let line: String = s[1..1 + len]
            .iter()
            .map(|c| (c.clamp(0.0, 255.0) as u8) as char)
            .collect();
        s[0] = 0.0;
        return Some(line);
    }
    if len < LINE_CAP {
        s[1 + len] = b as f32;
        s[0] = (len + 1) as f32;
    }
    None
}

// =============================================================================
// (2,2) Exhaustive single-prompt repo auditor
// =============================================================================

/// Streams source text; at each newline it runs the five sink rules (sql, shell, path, alloc, hash),
/// adds the learned severity of every unsanitised hit to the current slice's risk and emits
/// `0x80 | rule-hit bitmask`. Slices are `slice_lines` lines; the state keeps the line buffer, the line
/// count and the risk of the last 4 slices.
#[derive(Debug, Clone)]
pub struct RepoAuditor {
    pub slice_lines: usize,
}

impl RepoAuditor {
    pub fn for_copy(copy: u8) -> Self {
        Self {
            slice_lines: 2 + 3 * copy as usize,
        }
    }
    pub fn line_risk(w: &[f32], line: &str) -> (u8, f32) {
        let mut mask = 0u8;
        let mut risk = 0.0;
        for (i, (sink, safe)) in crate::fourth_mode_sweep_finish::line_rule_flags(line)
            .iter()
            .enumerate()
        {
            if *sink && !*safe {
                mask |= 1 << i;
                risk += w[i];
            }
        }
        (mask, risk)
    }
}

impl Kernel for RepoAuditor {
    fn domain(&self) -> u8 {
        2
    }
    fn topic(&self) -> u8 {
        2
    }
    fn name(&self) -> &'static str {
        "Exhaustive Single-Prompt 600-Slice Repo Auditor"
    }
    fn params(&self) -> BTreeMap<String, f64> {
        BTreeMap::from([("slice_lines".into(), self.slice_lines as f64)])
    }
    fn init_weights(&self, seed: u64) -> Vec<f32> {
        let mut r = SplitMix::new(seed);
        // Severities for sql, shell, path, alloc, hash.
        [9.0f32, 9.5, 7.5, 6.0, 5.0]
            .iter()
            .map(|x| x + 0.1 * r.next_f32())
            .collect()
    }
    fn state_dim(&self) -> usize {
        1 + LINE_CAP + 1 + 4
    }
    fn step(&self, w: &[f32], s: &mut [f32], b: u8) -> u8 {
        let Some(line) = push_line(&mut s[..1 + LINE_CAP], b) else {
            return 0;
        };
        let (mask, risk) = Self::line_risk(w, &line);
        let k = 1 + LINE_CAP;
        let line_no = s[k].max(0.0) as usize;
        let slot = (line_no / self.slice_lines) % 4;
        if line_no.is_multiple_of(self.slice_lines) {
            s[k + 1 + slot] = 0.0; // a new slice starts in this ring slot
        }
        s[k + 1 + slot] += risk;
        s[k] = ((line_no + 1) % 1_000_000) as f32;
        mask | 0x80
    }
    fn eval(&self, w: &[f32], s0: &[f32], probe: &[u8]) -> Vec<f32> {
        let mut s = s0.to_vec();
        let mut risks = Vec::new();
        for &b in probe {
            if self.step(w, &mut s, b) != 0 {
                risks.push(s[2 + LINE_CAP..].iter().sum());
            }
        }
        risks
    }
}

// =============================================================================
// (2,3) 4-role red / blue / verifier / judge quorum
// =============================================================================

/// Line-streamed quorum: red claims a sink, blue rebuts when a sanitiser is present, the verifier
/// confirms an unsanitised sink on the line, and the judge scores `w0*red - w1*blue + w2*verified + w3 +
/// bias` with learned role weights. Output per line: 0x80 | (1 confirmed, 0 rejected, 2 no claim).
/// State: line buffer + confirmed / rejected counts.
#[derive(Debug, Clone)]
pub struct QuorumJudge {
    pub bias: f32,
}

impl QuorumJudge {
    pub fn for_copy(copy: u8) -> Self {
        Self {
            bias: -0.5 - 0.1 * copy as f32,
        }
    }
    pub fn judge(&self, w: &[f32], line: &str) -> (u8, f32) {
        let flags = crate::fourth_mode_sweep_finish::line_rule_flags(line);
        if !flags.iter().any(|(s, _)| *s) {
            return (2, 0.0);
        }
        let blue = flags.iter().any(|(s, f)| *s && *f);
        let verified = flags.iter().any(|(s, f)| *s && !*f);
        let score =
            w[0] - w[1] * blue as u8 as f32 + w[2] * verified as u8 as f32 + w[3] + self.bias;
        (u8::from(score > 0.0), score)
    }
}

impl Kernel for QuorumJudge {
    fn domain(&self) -> u8 {
        2
    }
    fn topic(&self) -> u8 {
        3
    }
    fn name(&self) -> &'static str {
        "4-Slice Red/Blue/Verifier/Judge Adversarial Quorum"
    }
    fn params(&self) -> BTreeMap<String, f64> {
        BTreeMap::from([("judge_bias".into(), self.bias as f64)])
    }
    fn init_weights(&self, seed: u64) -> Vec<f32> {
        let mut r = SplitMix::new(seed);
        [1.0f32, 2.5, 1.5, 0.0]
            .iter()
            .map(|x| x + 0.05 * r.next_f32())
            .collect()
    }
    fn state_dim(&self) -> usize {
        1 + LINE_CAP + 2
    }
    fn step(&self, w: &[f32], s: &mut [f32], b: u8) -> u8 {
        let Some(line) = push_line(&mut s[..1 + LINE_CAP], b) else {
            return 0;
        };
        let (v, _) = self.judge(w, &line);
        match v {
            1 => s[1 + LINE_CAP] += 1.0,
            0 => s[2 + LINE_CAP] += 1.0,
            _ => {}
        }
        0x80 | v
    }
    fn eval(&self, w: &[f32], s0: &[f32], probe: &[u8]) -> Vec<f32> {
        let mut s = s0.to_vec();
        let mut scores = Vec::new();
        for &b in probe {
            if b == b'\n' {
                let len = (s[0].max(0.0) as usize).min(LINE_CAP);
                let line: String = s[1..1 + len]
                    .iter()
                    .map(|c| (c.clamp(0.0, 255.0) as u8) as char)
                    .collect();
                scores.push(self.judge(w, &line).1);
            }
            self.step(w, &mut s, b);
        }
        scores
    }
}

// =============================================================================
// (2,4) Slice-outer / prompt-inner batch I/O coalescer
// =============================================================================

/// Each byte is one prompt's cell request (cell = byte mod n_cells). Requests queue until `batch` are
/// pending; then each distinct cell is loaded ONCE (slice-outer) in learned priority order and serves
/// every waiting prompt (prompt-inner). Output: the first cell loaded when a batch flushes, else
/// `0x80 | queued cell` (request acknowledged).
/// State: [pending count | batch queued ids | loads | requests served].
#[derive(Debug, Clone)]
pub struct BatchCoalescer {
    pub batch: usize,
    pub n_cells: usize,
}

impl BatchCoalescer {
    pub fn for_copy(copy: u8) -> Self {
        Self {
            batch: 2 + copy as usize,
            n_cells: 12 + 5 * copy as usize,
        }
    }
    /// Distinct cells of a batch in load order (priority desc, then id).
    pub fn load_order(&self, w: &[f32], reqs: &[usize]) -> Vec<usize> {
        let mut u: Vec<usize> = reqs.iter().map(|r| r % self.n_cells).collect();
        u.sort_unstable();
        u.dedup();
        u.sort_by(|a, b| w[*b].total_cmp(&w[*a]).then(a.cmp(b)));
        u
    }
}

impl Kernel for BatchCoalescer {
    fn domain(&self) -> u8 {
        2
    }
    fn topic(&self) -> u8 {
        4
    }
    fn name(&self) -> &'static str {
        "Slice-Outer/Prompt-Inner Batch I/O Coalescer"
    }
    fn params(&self) -> BTreeMap<String, f64> {
        BTreeMap::from([
            ("batch".into(), self.batch as f64),
            ("n_cells".into(), self.n_cells as f64),
        ])
    }
    fn init_weights(&self, seed: u64) -> Vec<f32> {
        let mut r = SplitMix::new(seed);
        (0..self.n_cells).map(|_| r.next_f32()).collect()
    }
    fn state_dim(&self) -> usize {
        1 + self.batch + 2
    }
    fn step(&self, w: &[f32], s: &mut [f32], b: u8) -> u8 {
        let n = (s[0].max(0.0) as usize).min(self.batch - 1);
        s[1 + n] = (b as usize % self.n_cells) as f32;
        if n + 1 < self.batch {
            s[0] = (n + 1) as f32;
            return 0x80 | (b as usize % self.n_cells) as u8;
        }
        let reqs: Vec<usize> = s[1..1 + self.batch]
            .iter()
            .map(|x| x.max(0.0) as usize)
            .collect();
        let order = self.load_order(w, &reqs);
        s[1 + self.batch] += order.len() as f32;
        s[2 + self.batch] += reqs.len() as f32;
        s[0] = 0.0;
        order[0] as u8
    }
    fn eval(&self, w: &[f32], s0: &[f32], probe: &[u8]) -> Vec<f32> {
        let mut s = s0.to_vec();
        let mut v = Vec::new();
        for &b in probe {
            let before: Vec<usize> = s[1..1 + (s[0].max(0.0) as usize).min(self.batch - 1)]
                .iter()
                .map(|x| x.max(0.0) as usize)
                .collect();
            if self.step(w, &mut s, b) & 0x80 == 0 {
                let mut reqs = before;
                reqs.push(b as usize);
                v.extend(self.load_order(w, &reqs).into_iter().map(|c| c as f32));
            }
        }
        v
    }
}

// =============================================================================
// Engine constructors
// =============================================================================

/// The 8 copies of one (domain, topic) as boxed engines.
pub fn copies(domain: u8, topic: u8) -> Result<Vec<Box<dyn DeepEngine>>> {
    let mut v: Vec<Box<dyn DeepEngine>> = Vec::with_capacity(8);
    for c in 1..=8u8 {
        let e: Box<dyn DeepEngine> = match (domain, topic) {
            (1, 0) => Box::new(StreamEngine::new(CellTile::for_copy(c), c)),
            (1, 1) => Box::new(StreamEngine::new(CoLocated::for_copy(c), c)),
            (1, 2) => Box::new(StreamEngine::new(HorizonRing::for_copy(c), c)),
            (1, 3) => Box::new(StreamEngine::new(TrunkArena::for_copy(c), c)),
            (1, 4) => Box::new(StreamEngine::new(T2Codec::for_copy(c), c)),
            (2, 0) => Box::new(StreamEngine::new(SweepCursor::for_copy(c), c)),
            (2, 1) => Box::new(StreamEngine::new(HeatmapCkpt::for_copy(c), c)),
            (2, 2) => Box::new(StreamEngine::new(RepoAuditor::for_copy(c), c)),
            (2, 3) => Box::new(StreamEngine::new(QuorumJudge::for_copy(c), c)),
            (2, 4) => Box::new(StreamEngine::new(BatchCoalescer::for_copy(c), c)),
            _ => return Err(bad("deep engines here cover domains 1-2, topics 0-4")),
        };
        v.push(e);
    }
    Ok(v)
}

// =============================================================================
// Column 2: asynchronous io_uring / IoRing prefetch (nexus-fm-sys RingArena)
// =============================================================================

/// Column 2 check: the engine's saved state is written to a cell file; a double-buffered ring arena
/// (io_uring on Linux, IoRing on Windows 11, reader thread elsewhere) loads cell k+1 into one slot while
/// cell k is copied out of the other; the reassembled state equals the original byte for byte, and the
/// engine restored from it produces the same output as from the in-memory state.
///
/// Security: the file lives in a caller-chosen private temp dir and is removed afterwards; offsets are
/// computed here, never taken from input (CWE-22, CWE-129).
pub fn check_prefetch(
    e: &mut dyn DeepEngine,
    input: &[u8],
    dir: &std::path::Path,
) -> Result<DeepEvidence> {
    use nexus_fm_sys::arena::{Backend, RingArena};
    let arena_err = |x: nexus_fm_sys::SysError| bad(&format!("arena: {x}"));
    let s0 = e.save_state();
    let want = e.run(input)?;
    e.load_state(&s0)?;
    let cells = s0.len().div_ceil(CELL_BYTES).max(1);
    let mut file = s0.clone();
    file.resize(cells * CELL_BYTES, 0);
    std::fs::create_dir_all(dir)?;
    let path = dir.join(format!(
        "deep_{}_{}_{}.nxcells",
        e.domain(),
        e.topic(),
        e.config().copy
    ));
    std::fs::write(&path, &file)?;
    let prefer = if cfg!(windows) {
        Backend::IoRing
    } else {
        Backend::IoUring
    };
    let mut arena = RingArena::new(&path, CELL_BYTES, 1, prefer).map_err(arena_err)?;
    let backend = arena.backend();
    let mut got = Vec::with_capacity(file.len());
    arena.begin_load(0, &[0]).map_err(arena_err)?;
    for k in 0..cells {
        let slot = k % 2;
        if k + 1 < cells {
            // Prefetch the next cell into the other slot before consuming this one.
            arena
                .begin_load(1 - slot, &[((k + 1) * CELL_BYTES) as u64])
                .map_err(arena_err)?;
        }
        got.extend_from_slice(arena.finish_load(slot).map_err(arena_err)?);
    }
    let stats = arena.stats.clone();
    drop(arena);
    let _ = std::fs::remove_file(&path);
    if got != file {
        return Err(bad("prefetch: ring arena returned different bytes"));
    }
    e.load_state(&got[..s0.len()])?;
    let out = e.run(input)?;
    e.load_state(&s0)?;
    if out != want {
        return Err(bad(
            "prefetch: engine restored from prefetched cells behaves differently",
        ));
    }
    let c = e.config();
    c.validate()?;
    Ok(DeepEvidence {
        cap_id: deep_cap_id(e.domain(), e.topic(), c.copy, DeepColumn::Prefetch)?,
        column: DeepColumn::Prefetch,
        domain: e.domain(),
        topic: e.topic(),
        copy: c.copy,
        engine: e.name().to_string(),
        config_sha256: c.sha256(),
        detail: format!("{cells} cells double-buffered via {backend:?} ({} submissions, {} waits); restored run identical", stats.submissions, stats.waits),
    })
}
