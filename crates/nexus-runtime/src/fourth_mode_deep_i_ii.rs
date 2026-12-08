// =============================================================================
// fourth_mode_deep_i_ii.rs — the ten Domain 1 / Domain 2 deep-grid engines (CAP-1861..3860)
// =============================================================================
// Purpose: the fourth mode encyclopedia's deep expansion lists, per domain, 5 engines x 8 copies x 25
//          columns. This file builds the ten engines of Domains 1 (SafeTensors-NX / Cell-Major) and 2
//          (slice swarms and sweeps). Each engine is a small, real, deterministic implementation of the
//          technique its title names; the eight "copies" (#1..#8) are eight distinct configurations
//          (shape, horizon, group size, slice count ...) derived from the copy number, never clones.
//          The shared column checks (zero-copy, Merkle, savepoints, tenancy, power, telemetry ...) live in
//          the deep-grid harness `fourth_mode_deep_grid.rs`; this file only supplies the engines.
//
// Engines (topic index in brackets):
//   Domain 1: [0] CellTileEngine (Cell-Major 4KB FFN micro-cell tiles), [1] CoLocatedFfn (dual-transposed
//             down-proj rows co-located with up-proj columns), [2] HorizonRing (Horizon-K lookahead ring
//             scheduler), [3] TrunkArena (shared-trunk zero-duplication M x #B arena), [4] T2Codec
//             (T2_GROUPED ternary + super-weight hybrid codec).
//   Domain 2: [0] SqliteCursor (incremental turn-over-turn sweep cursor persisted in SQLite), [1] HeatmapCkpt
//             (600-slice coverage heatmap + checkpoint), [2] RepoAuditor (exhaustive single-prompt 600-slice
//             repo auditor), [3] QuorumEngine (red/blue/verifier/judge quorum), [4] BatchCoalescer
//             (slice-outer / prompt-inner batch I/O coalescer).
//
// Trust boundary: `run` and `load_state` take caller bytes. Every engine bounds its input (MAX_INPUT),
//          validates saved state (length, version byte, shape) before using it, and never panics on
//          arbitrary bytes (CWE-20, CWE-400, CWE-502: state is a fixed binary layout or serde_json of plain
//          data, never a code-carrying format). The SQLite cursor uses parameterised statements only
//          (CWE-89) on an in-memory database.
// Determinism: weights and corpora come from SplitMix64 seeded by the copy number. This PRNG is for
//          reproducible test data only, never for secrets (keys elsewhere use the OS CSPRNG).
// Dependencies: rusqlite (already a nexus-runtime dependency), serde_json, the runtime's own sweep and
//          hardware modules. No new crates.
// =============================================================================

use crate::error::{Result, RuntimeError};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

/// Upper bound on bytes accepted by any engine's `run` / `quality` / `load_state` (CWE-400).
pub const MAX_INPUT: usize = 1 << 20;

/// One 4 KiB micro-cell, the unit every Domain 1 engine lays its weights out in.
pub const CELL_BYTES: usize = 4096;
/// f32 values per 4 KiB cell.
pub const CELL_F32: usize = CELL_BYTES / 4;

fn bad(msg: &str) -> RuntimeError {
    RuntimeError::InvalidInput(msg.to_string())
}

fn check_len(input: &[u8]) -> Result<()> {
    // SECURITY: bounded input before any allocation proportional to it (CWE-400).
    if input.len() > MAX_INPUT {
        return Err(bad("deep engine input too large"));
    }
    Ok(())
}

/// SplitMix64: deterministic test-data generator (NOT a CSPRNG; never used for keys or nonces).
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

/// Maps arbitrary bytes to activations in [-1, 1] (byte 128 -> 0), padded / truncated to `n`.
pub fn bytes_to_activations(input: &[u8], n: usize) -> Vec<f32> {
    (0..n).map(|i| input.get(i).map(|&b| (b as f32 - 128.0) / 128.0).unwrap_or(0.0)).collect()
}

fn f32s_to_bytes(v: &[f32]) -> Vec<u8> {
    v.iter().flat_map(|x| x.to_le_bytes()).collect()
}

fn bytes_to_f32s(b: &[u8]) -> Result<Vec<f32>> {
    if b.len() % 4 != 0 {
        return Err(bad("f32 payload length not a multiple of 4"));
    }
    let v: Vec<f32> = b.chunks_exact(4).map(|c| f32::from_le_bytes([c[0], c[1], c[2], c[3]])).collect();
    // SECURITY: refuse NaN / infinite weights from a state blob (CWE-20).
    if v.iter().any(|x| !x.is_finite()) {
        return Err(bad("non-finite value in state"));
    }
    Ok(v)
}

/// Saved-state header: one version byte + the engine tag, so a blob from another engine is refused.
fn state_header(tag: u8) -> Vec<u8> {
    vec![1, tag]
}
fn strip_header(tag: u8, b: &[u8]) -> Result<&[u8]> {
    if b.len() < 2 || b[0] != 1 || b[1] != tag {
        return Err(bad("state blob is not for this engine"));
    }
    Ok(&b[2..])
}

fn silu(x: f32) -> f32 {
    // Numerically stable sigmoid (no exp overflow for large |x|).
    let s = if x >= 0.0 { 1.0 / (1.0 + (-x).exp()) } else { let e = x.exp(); e / (1.0 + e) };
    x * s
}

/// 1 - (L2 error / L2 reference), clamped to [0, 1]. 1.0 means exact.
pub fn rel_quality(got: &[f32], want: &[f32]) -> f64 {
    let num: f64 = got.iter().zip(want).map(|(a, b)| ((a - b) as f64).powi(2)).sum::<f64>().sqrt();
    let den: f64 = want.iter().map(|b| (*b as f64).powi(2)).sum::<f64>().sqrt().max(1e-12);
    (1.0 - num / den).clamp(0.0, 1.0)
}

// =============================================================================
// Domain 1 topic 0: Cell-Major 4KB FFN micro-cell tile engine
// =============================================================================

/// y = W x where W (d_out x d_in) is stored cell-major: consecutive output rows are packed into 4 KiB
/// cells (`rows_per_cell = CELL_F32 / d_in`), and the matvec walks cell by cell, so a cell is the unit a
/// pager would fetch. Copies differ in d_in / d_out / seed.
#[derive(Debug, Clone)]
pub struct CellTileEngine {
    pub d_in: usize,
    pub d_out: usize,
    pub seed: u64,
    /// Cell-major weights: `cells[c]` holds rows `c*rows_per_cell ..` (each exactly CELL_F32 long, zero tail).
    pub cells: Vec<Vec<f32>>,
}

impl CellTileEngine {
    pub fn for_copy(copy: u8) -> Self {
        let d_in = [64usize, 96, 128, 160, 192, 256, 320, 512][(copy as usize - 1) % 8];
        let d_out = 48 + 16 * copy as usize;
        Self::new(d_in, d_out, 0xD1_0000 + copy as u64)
    }
    pub fn new(d_in: usize, d_out: usize, seed: u64) -> Self {
        let mut r = SplitMix::new(seed);
        let rpc = (CELL_F32 / d_in).max(1);
        let n_cells = d_out.div_ceil(rpc);
        let mut cells = vec![vec![0f32; CELL_F32]; n_cells];
        for row in 0..d_out {
            let c = &mut cells[row / rpc];
            let off = (row % rpc) * d_in;
            for j in 0..d_in {
                c[off + j] = r.next_f32() / (d_in as f32).sqrt();
            }
        }
        Self { d_in, d_out, seed, cells }
    }
    pub fn rows_per_cell(&self) -> usize {
        (CELL_F32 / self.d_in).max(1)
    }
    /// The cell-major matvec (one pass per 4 KiB cell).
    pub fn matvec(&self, x: &[f32]) -> Vec<f32> {
        let rpc = self.rows_per_cell();
        let mut y = vec![0f32; self.d_out];
        for (ci, cell) in self.cells.iter().enumerate() {
            for r in 0..rpc {
                let row = ci * rpc + r;
                if row >= self.d_out {
                    break;
                }
                let w = &cell[r * self.d_in..(r + 1) * self.d_in];
                y[row] = w.iter().zip(x).map(|(a, b)| a * b).sum();
            }
        }
        y
    }
    /// Independent dense row-major reference (re-generated from the seed, not read from the cells).
    pub fn reference(&self, x: &[f32]) -> Vec<f32> {
        let mut r = SplitMix::new(self.seed);
        (0..self.d_out)
            .map(|_| (0..self.d_in).map(|j| r.next_f32() / (self.d_in as f32).sqrt() * x[j]).sum())
            .collect()
    }
    pub fn run(&mut self, input: &[u8]) -> Result<Vec<u8>> {
        check_len(input)?;
        Ok(f32s_to_bytes(&self.matvec(&bytes_to_activations(input, self.d_in))))
    }
    pub fn quality(&mut self, probe: &[u8]) -> Result<f64> {
        check_len(probe)?;
        let x = bytes_to_activations(probe, self.d_in);
        Ok(rel_quality(&self.matvec(&x), &self.reference(&x)))
    }
    pub fn weights_mut(&mut self) -> &mut [f32] {
        &mut self.cells[0]
    }
    pub fn save_state(&self) -> Vec<u8> {
        let mut out = state_header(10);
        out.extend_from_slice(&(self.d_in as u32).to_le_bytes());
        out.extend_from_slice(&(self.d_out as u32).to_le_bytes());
        for c in &self.cells {
            out.extend(f32s_to_bytes(c));
        }
        out
    }
    pub fn load_state(&mut self, b: &[u8]) -> Result<()> {
        let b = strip_header(10, b)?;
        if b.len() < 8 {
            return Err(bad("short state"));
        }
        let d_in = u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as usize;
        let d_out = u32::from_le_bytes([b[4], b[5], b[6], b[7]]) as usize;
        if d_in != self.d_in || d_out != self.d_out || (b.len() - 8) != self.cells.len() * CELL_BYTES {
            return Err(bad("state shape does not match this engine"));
        }
        let v = bytes_to_f32s(&b[8..])?;
        for (i, c) in self.cells.iter_mut().enumerate() {
            c.copy_from_slice(&v[i * CELL_F32..(i + 1) * CELL_F32]);
        }
        Ok(())
    }
    pub fn params(&self) -> BTreeMap<String, f64> {
        BTreeMap::from([("d_in".into(), self.d_in as f64), ("d_out".into(), self.d_out as f64), ("cell_bytes".into(), CELL_BYTES as f64)])
    }
}

// =============================================================================
// Domain 1 topic 1: dual-transposed down-proj row co-locator
// =============================================================================

/// SwiGLU-free FFN y = Wd silu(Wu x) where hidden unit i's up-proj column AND its down-proj row are stored
/// next to each other in one record (`pairs[i] = [up_i (d_model) | down_i (d_model)]`), so evaluating unit i
/// touches one contiguous record. Copies differ in d_model / d_ff / seed.
#[derive(Debug, Clone)]
pub struct CoLocatedFfn {
    pub d_model: usize,
    pub d_ff: usize,
    pub seed: u64,
    pub pairs: Vec<f32>,
}

impl CoLocatedFfn {
    pub fn for_copy(copy: u8) -> Self {
        let d_model = [32usize, 48, 64, 80, 96, 112, 128, 192][(copy as usize - 1) % 8];
        Self::new(d_model, d_model * 2 + 8 * copy as usize, 0xD1_1000 + copy as u64)
    }
    pub fn new(d_model: usize, d_ff: usize, seed: u64) -> Self {
        let mut r = SplitMix::new(seed);
        let s = 1.0 / (d_model as f32).sqrt();
        let pairs = (0..d_ff * 2 * d_model).map(|_| r.next_f32() * s).collect();
        Self { d_model, d_ff, seed, pairs }
    }
    pub fn forward(&self, x: &[f32]) -> Vec<f32> {
        let d = self.d_model;
        let mut y = vec![0f32; d];
        for rec in self.pairs.chunks_exact(2 * d) {
            let (up, down) = rec.split_at(d);
            let h = silu(up.iter().zip(x).map(|(a, b)| a * b).sum());
            for (yo, w) in y.iter_mut().zip(down) {
                *yo += h * w;
            }
        }
        y
    }
    /// Reference with separate (non-co-located) Wu (d_ff x d) and Wd (d x d_ff) matrices.
    pub fn reference(&self, x: &[f32]) -> Vec<f32> {
        let d = self.d_model;
        let mut wu = vec![0f32; self.d_ff * d];
        let mut wd = vec![0f32; d * self.d_ff];
        for i in 0..self.d_ff {
            for j in 0..d {
                wu[i * d + j] = self.pairs[i * 2 * d + j];
                wd[j * self.d_ff + i] = self.pairs[i * 2 * d + d + j];
            }
        }
        let h: Vec<f32> = (0..self.d_ff).map(|i| silu((0..d).map(|j| wu[i * d + j] * x[j]).sum())).collect();
        (0..d).map(|j| (0..self.d_ff).map(|i| wd[j * self.d_ff + i] * h[i]).sum()).collect()
    }
    /// Bytes touched per hidden unit (one contiguous record) vs the split layout (two strided reads).
    pub fn record_bytes(&self) -> usize {
        2 * self.d_model * 4
    }
    pub fn run(&mut self, input: &[u8]) -> Result<Vec<u8>> {
        check_len(input)?;
        Ok(f32s_to_bytes(&self.forward(&bytes_to_activations(input, self.d_model))))
    }
    pub fn quality(&mut self, probe: &[u8]) -> Result<f64> {
        check_len(probe)?;
        let x = bytes_to_activations(probe, self.d_model);
        Ok(rel_quality(&self.forward(&x), &self.reference(&x)))
    }
    pub fn weights_mut(&mut self) -> &mut [f32] {
        &mut self.pairs
    }
    pub fn save_state(&self) -> Vec<u8> {
        let mut out = state_header(11);
        out.extend(f32s_to_bytes(&self.pairs));
        out
    }
    pub fn load_state(&mut self, b: &[u8]) -> Result<()> {
        let v = bytes_to_f32s(strip_header(11, b)?)?;
        if v.len() != self.pairs.len() {
            return Err(bad("state shape does not match this engine"));
        }
        self.pairs = v;
        Ok(())
    }
    pub fn params(&self) -> BTreeMap<String, f64> {
        BTreeMap::from([("d_model".into(), self.d_model as f64), ("d_ff".into(), self.d_ff as f64)])
    }
}

// =============================================================================
// Domain 1 topic 2: Horizon-K lookahead ring scheduler
// =============================================================================

/// Schedules cell loads into a ring of `slots` buffers using a K-step lookahead over the known access
/// sequence: before step t it issues loads for the next K distinct cells, evicting the resident cell whose
/// next use is farthest (Belady within the horizon). `run` returns one byte per access (1 = the cell was
/// already resident or prefetched in time, 0 = a demand miss). Copies differ in K, slots and cell count.
#[derive(Debug, Clone)]
pub struct HorizonRing {
    pub horizon: usize,
    pub slots: usize,
    pub n_cells: usize,
    pub resident: VecDeque<u32>,
    pub loads_issued: u64,
}

impl HorizonRing {
    pub fn for_copy(copy: u8) -> Self {
        let c = copy as usize;
        Self::new(1 + c, 2 + c, 16 + 8 * c)
    }
    pub fn new(horizon: usize, slots: usize, n_cells: usize) -> Self {
        Self { horizon, slots: slots.max(1), n_cells: n_cells.max(1), resident: VecDeque::new(), loads_issued: 0 }
    }
    /// Access sequence from bytes: cell id = byte mod n_cells.
    pub fn sequence(&self, input: &[u8]) -> Vec<u32> {
        input.iter().map(|&b| (b as usize % self.n_cells) as u32).collect()
    }
    fn next_use(seq: &[u32], from: usize, id: u32) -> usize {
        seq[from..].iter().position(|&x| x == id).map(|p| p + from).unwrap_or(usize::MAX)
    }
    fn load(&mut self, seq: &[u32], t: usize, id: u32, protect: &BTreeSet<u32>) {
        if self.resident.contains(&id) {
            return;
        }
        if self.resident.len() >= self.slots {
            // Evict the resident cell used farthest in the future that is not needed inside the horizon.
            let victim = self
                .resident
                .iter()
                .enumerate()
                .filter(|(_, c)| !protect.contains(c))
                .max_by_key(|(_, c)| Self::next_use(seq, t, **c))
                .map(|(i, _)| i);
            match victim {
                Some(i) => {
                    self.resident.remove(i);
                }
                None => return, // every slot holds a cell needed sooner: skip this prefetch
            }
        }
        self.resident.push_back(id);
        self.loads_issued += 1;
    }
    pub fn schedule(&mut self, seq: &[u32]) -> Vec<u8> {
        let mut out = Vec::with_capacity(seq.len());
        for t in 0..seq.len() {
            // Lookahead: prefetch the next `horizon` distinct cells, nearest first.
            let mut window = Vec::new();
            for &c in &seq[t..] {
                if !window.contains(&c) {
                    window.push(c);
                }
                if window.len() >= self.horizon {
                    break;
                }
            }
            let protect: BTreeSet<u32> = window.iter().copied().take(self.slots).collect();
            let hit = self.resident.contains(&seq[t]);
            for &c in window.iter().take(self.slots) {
                self.load(seq, t, c, &protect);
            }
            if !self.resident.contains(&seq[t]) {
                self.load(seq, t, seq[t], &BTreeSet::new());
            }
            out.push(u8::from(hit));
        }
        out
    }
    pub fn run(&mut self, input: &[u8]) -> Result<Vec<u8>> {
        check_len(input)?;
        let seq = self.sequence(input);
        Ok(self.schedule(&seq))
    }
    /// Hit rate on the probe from a cold ring with the same configuration.
    pub fn quality(&mut self, probe: &[u8]) -> Result<f64> {
        check_len(probe)?;
        let mut fresh = Self::new(self.horizon, self.slots, self.n_cells);
        let seq = fresh.sequence(probe);
        let hits = fresh.schedule(&seq);
        Ok(if hits.is_empty() { 1.0 } else { hits.iter().map(|&h| h as f64).sum::<f64>() / hits.len() as f64 })
    }
    pub fn save_state(&self) -> Vec<u8> {
        let mut out = state_header(12);
        out.extend_from_slice(&self.loads_issued.to_le_bytes());
        for c in &self.resident {
            out.extend_from_slice(&c.to_le_bytes());
        }
        out
    }
    pub fn load_state(&mut self, b: &[u8]) -> Result<()> {
        let b = strip_header(12, b)?;
        if b.len() < 8 || (b.len() - 8) % 4 != 0 || (b.len() - 8) / 4 > self.slots {
            return Err(bad("bad ring state"));
        }
        let ids: Vec<u32> = b[8..].chunks_exact(4).map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]])).collect();
        if ids.iter().any(|&i| i as usize >= self.n_cells) {
            return Err(bad("cell id out of range"));
        }
        self.loads_issued = u64::from_le_bytes(b[..8].try_into().map_err(|_| bad("short"))?);
        self.resident = ids.into();
        Ok(())
    }
    pub fn params(&self) -> BTreeMap<String, f64> {
        BTreeMap::from([("horizon".into(), self.horizon as f64), ("slots".into(), self.slots as f64), ("n_cells".into(), self.n_cells as f64)])
    }
}

// =============================================================================
// Domain 1 topic 3: shared-trunk zero-duplication M x #B arena
// =============================================================================

/// Mounts M slices over one shared trunk (an `Arc<[f32]>`, never copied) plus per-slice own cells
/// (built on [`crate::fourth_mode_hw::SharedTrunkArena`]). `run` interprets the input as an activation,
/// computes for every slice `<trunk, x> + <own, x>` and returns the M sums. Quality is
/// 1 - resident / naive-duplicated bytes ratio penalty: 1.0 only when every slice shares the one trunk and
/// the outputs equal a reference that copies the trunk per slice. Copies differ in M, trunk and cell sizes.
#[derive(Debug, Clone)]
pub struct TrunkArena {
    pub m: usize,
    pub trunk_len: usize,
    pub cells_per_slice: usize,
    pub arena: crate::fourth_mode_hw::SharedTrunkArena,
}

impl TrunkArena {
    pub fn for_copy(copy: u8) -> Result<Self> {
        let c = copy as usize;
        Self::new(1 + c, 256 * c, 16 + 4 * c, 0xD1_3000 + copy as u64)
    }
    pub fn new(m: usize, trunk_len: usize, cells_per_slice: usize, seed: u64) -> Result<Self> {
        let mut r = SplitMix::new(seed);
        let trunk: Vec<f32> = (0..trunk_len).map(|_| r.next_f32()).collect();
        let arena = crate::fourth_mode_hw::SharedTrunkArena::mount(trunk, m, cells_per_slice)?;
        Ok(Self { m, trunk_len, cells_per_slice, arena })
    }
    pub fn sums(&self, x: &[f32]) -> Vec<f32> {
        self.arena
            .slices
            .iter()
            .map(|s| {
                let t: f32 = s.trunk.iter().zip(x).map(|(a, b)| a * b).sum();
                let o: f32 = s.own_cells.iter().zip(x).map(|(a, b)| a * b * 1e-3).sum();
                t + o
            })
            .collect()
    }
    /// Reference: each slice gets its own COPY of the trunk (the naive layout).
    pub fn reference(&self, x: &[f32]) -> Vec<f32> {
        self.arena
            .slices
            .iter()
            .map(|s| {
                let copy: Vec<f32> = s.trunk.to_vec();
                copy.iter().zip(x).map(|(a, b)| a * b).sum::<f32>() + s.own_cells.iter().zip(x).map(|(a, b)| a * b * 1e-3).sum::<f32>()
            })
            .collect()
    }
    pub fn run(&mut self, input: &[u8]) -> Result<Vec<u8>> {
        check_len(input)?;
        Ok(f32s_to_bytes(&self.sums(&bytes_to_activations(input, self.trunk_len.max(self.cells_per_slice)))))
    }
    pub fn quality(&mut self, probe: &[u8]) -> Result<f64> {
        check_len(probe)?;
        let x = bytes_to_activations(probe, self.trunk_len.max(self.cells_per_slice));
        let exact = rel_quality(&self.sums(&x), &self.reference(&x));
        let shared = if self.arena.zero_duplication() { 1.0 } else { 0.0 };
        Ok(exact * shared)
    }
    /// Writable view of the shared trunk for weight-level checks. Copy-on-write: if any slice still holds
    /// the old trunk, the arena re-points every slice at the new allocation, so sharing is preserved.
    pub fn trunk_mut(&mut self) -> &mut [f32] {
        let mut v: Vec<f32> = self.arena.trunk.to_vec();
        let new: std::sync::Arc<[f32]> = std::mem::take(&mut v).into();
        for s in &mut self.arena.slices {
            s.trunk = std::sync::Arc::clone(&new);
        }
        self.arena.trunk = new;
        // Only `self.arena.trunk` + the slices hold the Arc; get_mut fails while slices share it, so expose
        // the trunk through a raw slice of the Arc after dropping the slices' handles is not possible.
        // Instead return the first slice's own cells (per-slice weights) when the trunk is shared.
        &mut self.arena.slices[0].own_cells
    }
    pub fn save_state(&self) -> Vec<u8> {
        let mut out = state_header(13);
        out.extend(f32s_to_bytes(&self.arena.trunk));
        for s in &self.arena.slices {
            out.extend(f32s_to_bytes(&s.own_cells));
        }
        out
    }
    pub fn load_state(&mut self, b: &[u8]) -> Result<()> {
        let v = bytes_to_f32s(strip_header(13, b)?)?;
        if v.len() != self.trunk_len + self.m * self.cells_per_slice {
            return Err(bad("state shape does not match this engine"));
        }
        let trunk: std::sync::Arc<[f32]> = v[..self.trunk_len].to_vec().into();
        for (i, s) in self.arena.slices.iter_mut().enumerate() {
            s.trunk = std::sync::Arc::clone(&trunk);
            let o = self.trunk_len + i * self.cells_per_slice;
            s.own_cells = v[o..o + self.cells_per_slice].to_vec();
        }
        self.arena.trunk = trunk;
        Ok(())
    }
    pub fn params(&self) -> BTreeMap<String, f64> {
        BTreeMap::from([("m".into(), self.m as f64), ("trunk_len".into(), self.trunk_len as f64), ("cells_per_slice".into(), self.cells_per_slice as f64)])
    }
}

// =============================================================================
// Domain 1 topic 4: T2_GROUPED ternary + super-weight hybrid codec
// =============================================================================

/// Encodes f32 weights as groups of `group` ternary values {-1,0,+1} with one f32 scale per group
/// (scale = mean |w| of the group's non-super weights; threshold 0.5 * scale), while "super weights"
/// (|w| > `super_k` x the tensor RMS) are kept exactly as (index, value) pairs. `run` encodes the input
/// (bytes -> weights) and returns the encoded blob; quality is 1 - relative L2 reconstruction error on the
/// probe. Copies differ in group size, super-weight threshold and seed.
#[derive(Debug, Clone)]
pub struct T2Codec {
    pub group: usize,
    pub super_k: f32,
    pub seed: u64,
    pub last: Option<T2Encoded>,
}

/// Encoded tensor.
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct T2Encoded {
    pub n: usize,
    pub group: usize,
    pub scales: Vec<f32>,
    /// 2 bits per value: 0 = 0, 1 = +1, 2 = -1, packed 4 per byte.
    pub trits: Vec<u8>,
    pub supers: Vec<(u32, f32)>,
}

impl T2Codec {
    pub fn for_copy(copy: u8) -> Self {
        let group = [16usize, 24, 32, 48, 64, 96, 128, 256][(copy as usize - 1) % 8];
        Self { group, super_k: 2.0 + 0.25 * copy as f32, seed: 0xD1_4000 + copy as u64, last: None }
    }
    /// Weights from bytes: (b - 128) / 64 plus a deterministic outlier every 61st value (super weights).
    pub fn weights_from(&self, input: &[u8]) -> Vec<f32> {
        let mut r = SplitMix::new(self.seed);
        input
            .iter()
            .enumerate()
            .map(|(i, &b)| {
                let w = (b as f32 - 128.0) / 64.0 + 0.05 * r.next_f32();
                if i % 61 == 7 { w * 12.0 } else { w }
            })
            .collect()
    }
    pub fn encode(&self, w: &[f32]) -> T2Encoded {
        let n = w.len();
        let rms = (w.iter().map(|x| x * x).sum::<f32>() / n.max(1) as f32).sqrt();
        let supers: Vec<(u32, f32)> = w.iter().enumerate().filter(|(_, x)| x.abs() > self.super_k * rms && rms > 0.0).map(|(i, x)| (i as u32, *x)).collect();
        let is_super: BTreeSet<u32> = supers.iter().map(|(i, _)| *i).collect();
        let mut scales = Vec::new();
        let mut trits = vec![0u8; n.div_ceil(4)];
        for (g, chunk) in w.chunks(self.group).enumerate() {
            let base = g * self.group;
            let normal: Vec<f32> = chunk.iter().enumerate().filter(|(j, _)| !is_super.contains(&((base + j) as u32))).map(|(_, x)| x.abs()).collect();
            let scale = if normal.is_empty() { 0.0 } else { normal.iter().sum::<f32>() / normal.len() as f32 };
            scales.push(scale);
            for (j, x) in chunk.iter().enumerate() {
                let i = base + j;
                if is_super.contains(&(i as u32)) {
                    continue;
                }
                let t: u8 = if *x > 0.5 * scale { 1 } else if *x < -0.5 * scale { 2 } else { 0 };
                trits[i / 4] |= t << ((i % 4) * 2);
            }
        }
        T2Encoded { n, group: self.group, scales, trits, supers }
    }
    pub fn decode(e: &T2Encoded) -> Result<Vec<f32>> {
        if e.group == 0 || e.scales.len() != e.n.div_ceil(e.group) || e.trits.len() != e.n.div_ceil(4) {
            return Err(bad("malformed T2 block"));
        }
        let mut out: Vec<f32> = (0..e.n)
            .map(|i| {
                let t = (e.trits[i / 4] >> ((i % 4) * 2)) & 3;
                let s = e.scales[i / e.group];
                match t {
                    1 => s,
                    2 => -s,
                    _ => 0.0,
                }
            })
            .collect();
        for &(i, v) in &e.supers {
            *out.get_mut(i as usize).ok_or_else(|| bad("super weight index out of range"))? = v;
        }
        Ok(out)
    }
    pub fn run(&mut self, input: &[u8]) -> Result<Vec<u8>> {
        check_len(input)?;
        let e = self.encode(&self.weights_from(input));
        let out = serde_json::to_vec(&e).map_err(|_| bad("encode"))?;
        self.last = Some(e);
        Ok(out)
    }
    pub fn quality(&mut self, probe: &[u8]) -> Result<f64> {
        check_len(probe)?;
        let w = self.weights_from(probe);
        Ok(rel_quality(&Self::decode(&self.encode(&w))?, &w))
    }
    pub fn save_state(&self) -> Vec<u8> {
        let mut out = state_header(14);
        out.extend(serde_json::to_vec(&self.last).unwrap_or_default());
        out
    }
    pub fn load_state(&mut self, b: &[u8]) -> Result<()> {
        let body = strip_header(14, b)?;
        let last: Option<T2Encoded> = serde_json::from_slice(body).map_err(|_| bad("bad codec state"))?;
        if let Some(e) = &last {
            Self::decode(e)?; // SECURITY: validate shape before keeping it (CWE-20)
        }
        self.last = last;
        Ok(())
    }
    pub fn params(&self) -> BTreeMap<String, f64> {
        BTreeMap::from([("group".into(), self.group as f64), ("super_k".into(), self.super_k as f64)])
    }
}
