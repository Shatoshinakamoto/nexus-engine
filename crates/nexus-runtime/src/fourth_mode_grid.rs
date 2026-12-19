// =============================================================================
// File: crates/nexus-runtime/src/fourth_mode_grid.rs
// @security NIST SP 800-53 SI-7 / SI-10 / SC-13 / AU-10 / CP-10, NIST SSDF PW.5 / PW.8, OWASP ASVS L2 V5.1 / V6,
//           CWE-20 / CWE-345 / CWE-347 / CWE-362 / CWE-400 / CWE-502
// Purpose: Fourth Model Mode combinatorial rows built 2026-12-07 (opt-in; nothing in the default runtime
//          path calls this module).
//   Part A (CAP-561..860): the encyclopedia crosses 15 storage "topics" (cell-major tiles, T2 packing,
//          dual-transposed down-proj, Horizon-K router, ...) with 20 "techniques" (sub-budget clamping,
//          telemetry header, shared RoPE arena, ...). This file implements the techniques as generic
//          functions over a topic's numeric tile ([`TopicTile`]) and builds each topic's tile from its
//          real structure ([`build_topic_tile`]). The O_DIRECT/preadv2, userfaultfd, thermal and AES-XTS
//          columns and the shared-trunk / Merkle topics were added 2026-12-08 (fourth_mode_hw.rs);
//          PCIe sensing and the WebGPU / VRAM waterfall topics need a GPU and stay on the PC pass.
//   Part B (CAP-861..977): the encyclopedia crosses sweep / backbone "topics" with cross-cutting
//          "qualities". This file implements six of them generically over any serde state: binary wire
//          frames, a pre-execution invariant gate, Ed25519 provenance binding, bounded-memory and
//          deadline SLA enforcement, savepoint rollback with crash recovery, and canary-guarded
//          self-healing fallback. Desktop-UI telemetry, hardware-key isolation and hardware power
//          sensing are NOT implemented here.
// Scope:   unit scale; see docs/features/fourth-mode-swarm-sweeps.md for exactly what a ticked row means.
// Inputs:  in-memory states and tiles; savepoint files in a caller-chosen directory.
// Dependencies: ring (Ed25519), sha2/hex, serde/serde_json, nexus-ollama (cell-major structures). No new crates.
// =============================================================================

use crate::error::{Result, RuntimeError};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};

fn bad(msg: impl Into<String>) -> RuntimeError {
    RuntimeError::InvalidInput(msg.into())
}

// =============================================================================
// Part A: topics and their numeric tiles
// =============================================================================

/// A topic's numeric payload: `rows x cols` row-major f32.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TopicTile {
    pub topic: GridTopic,
    pub rows: usize,
    pub cols: usize,
    pub data: Vec<f32>,
}

impl TopicTile {
    pub fn row(&self, r: usize) -> &[f32] {
        &self.data[r * self.cols..(r + 1) * self.cols]
    }
    /// Ternary codes of the tile (BitNet absmean rule over the whole tile).
    pub fn ternary_codes(&self) -> Vec<i8> {
        let mean = self.data.iter().map(|v| v.abs()).sum::<f32>() / self.data.len().max(1) as f32;
        let s = if mean > 0.0 { mean } else { 1.0 };
        self.data
            .iter()
            .map(|v| (v / s).round().clamp(-1.0, 1.0) as i8)
            .collect()
    }
    /// Tile bytes (little-endian f32).
    pub fn to_bytes(&self) -> Vec<u8> {
        self.data.iter().flat_map(|v| v.to_le_bytes()).collect()
    }
}

/// Storage topics of CAP-561..860 that have a real structure in this repository. Index = row block
/// (`CAP-(561 + 20 * index) ..= CAP-(580 + 20 * index)`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum GridTopic {
    /// 0: 4KB Cell-Major Binary Tile Header & Alignment.
    CellMajorTile = 0,
    /// 1: T2_GROUPED Sub-Byte Ternary Bitplane Packing.
    T2Grouped = 1,
    /// 2: Dual-Transposed Down-Projection Column Co-Location.
    DualTransposedDown = 2,
    /// 3: Horizon-K Lookahead Router Prefetch Queue.
    HorizonRouter = 3,
    /// 4: Shared-Trunk Zero-Duplication M x #B Memory Arena (added 2026-12-08, fourth_mode_hw.rs).
    SharedTrunk = 4,
    /// 5: O(1) Mamba-2 / SSM Latent State Section Handoff.
    SsmHandoff = 5,
    /// 6: Per-Tile SHA-256 & BLAKE3 Merkle Verification (added 2026-12-08, fourth_mode_hw.rs).
    MerkleVerify = 6,
    /// 7: Append-Only .nxdelta Copy-on-Write Overlay Ring.
    NxDeltaOverlay = 7,
    /// 8: Matryoshka Progressive Prefix Channel Slicing.
    Matryoshka = 8,
    /// 9: Heterogeneous VRAM-L1 / DRAM-L2 / NVMe-L3 Waterfall Cache (added 2026-12-12, fourth_mode_pcie.rs).
    Waterfall = 9,
    /// 10: AVX2 / AVX-512 VNNI / ARM NEON Register Swizzle Profiles.
    SwizzleProfiles = 10,
    /// 11: WebGPU / Vulkan storage-buffer zero-copy page mapping (added 2026-12-12, fourth_mode_webgpu_paging.rs).
    /// Its tile is read back through a real GPU page pool, so building it needs NEXUS_GPU_CELLS=1 and a hardware
    /// adapter; it is not in [`GridTopic::ALL`] so CPU-only loops never touch the GPU.
    WebGpuPaging = 11,
    /// 12: Detachable #B Standalone Sub-Model Carving Engine.
    Carving = 12,
    /// 13: Super-Weight Sparse COO High-Precision Outlier Lane.
    SuperWeightCoo = 13,
    /// 14: Content-Addressed Global Micro-Cell Deduplication Pool.
    CasPool = 14,
}

impl GridTopic {
    pub const ALL: [GridTopic; 14] = [
        Self::CellMajorTile,
        Self::T2Grouped,
        Self::DualTransposedDown,
        Self::HorizonRouter,
        Self::SharedTrunk,
        Self::SsmHandoff,
        Self::MerkleVerify,
        Self::NxDeltaOverlay,
        Self::Matryoshka,
        Self::Waterfall,
        Self::SwizzleProfiles,
        Self::Carving,
        Self::SuperWeightCoo,
        Self::CasPool,
    ];
    /// First CAP id of this topic's 20-row block.
    pub fn first_cap(self) -> u32 {
        561 + 20 * self as u32
    }
}

/// Technique columns that are implemented (0-based index inside a topic block). Columns 1 (O_DIRECT
/// preadv2), 2 (userfaultfd), 10 (thermal / battery throttling) and 13 (AES-256-XTS) were added on
/// 2026-12-08 in fourth_mode_hw.rs; column 6 (PCIe congestion valve, fourth_mode_pcie.rs, 2026-12-12) runs against a scripted DMA probe; the real
/// driver counter is PC check FM-PC-33. The WebGPU topic (11) stays open.
pub const IMPLEMENTED_TECHNIQUES: [usize; 20] = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19,
];

fn prng(seed: u64, n: usize) -> Vec<f32> {
    let mut x = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
    (0..n)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            ((x >> 40) as f32 / (1u64 << 24) as f32) * 2.0 - 1.0
        })
        .collect()
}

/// Builds the topic's real structure from seeded synthetic weights and returns its numeric tile
/// (always 16 x 16 so every technique, including the power-of-two Hadamard, applies).
pub fn build_topic_tile(topic: GridTopic, seed: u64) -> Result<TopicTile> {
    use nexus_ollama::safetensors_nx as nx;
    const D: usize = 16;
    let tile = |data: Vec<f32>| -> Result<TopicTile> {
        if data.len() != D * D || data.iter().any(|v| !v.is_finite()) {
            return Err(bad("topic tile must be 16 x 16 finite"));
        }
        Ok(TopicTile {
            topic,
            rows: D,
            cols: D,
            data,
        })
    };
    let w = |s: u64| prng(seed ^ s, D * D);
    let cells = |s: u64| -> Result<Vec<nx::CellMajorMicroCell>> {
        nx::compile_ffn_to_cell_major(
            0,
            D * 4,
            D * 4,
            4,
            &prng(seed ^ s, D * 4 * D * 4),
            &prng(seed ^ s ^ 1, D * 4 * D * 4),
            &prng(seed ^ s ^ 2, D * 4 * D * 4),
            "lineage",
            "Apache-2.0",
        )
        .map_err(RuntimeError::from)
    };
    match topic {
        GridTopic::CellMajorTile => {
            // 16 cells x first 16 dims of their 64-D concept centroids.
            let c = cells(11)?;
            tile(
                c.iter()
                    .take(D)
                    .flat_map(|c| c.concept_centroid[..D].to_vec())
                    .collect(),
            )
        }
        GridTopic::T2Grouped => {
            tile(crate::fourth_mode_core::T2GroupedTensor::encode(&w(12), 16)?.dequantize_f32())
        }
        GridTopic::DualTransposedDown => {
            // Rows of (W_down[:, n0..n0+16])^T: the co-located layout the cell stores.
            let down = w(13);
            let mut t = vec![0f32; D * D];
            for i in 0..D {
                for j in 0..D {
                    t[j * D + i] = down[i * D + j];
                }
            }
            tile(t)
        }
        GridTopic::HorizonRouter => {
            let r = crate::fourth_mode_core::HorizonRouter::new(
                D,
                vec![(0..D).map(|k| prng(seed ^ 14 ^ k as u64, D)).collect()],
            )?;
            tile(r.centroids[0].concat())
        }
        GridTopic::SharedTrunk => {
            // The tile is the trunk as seen through slice 2 of 4 mounted slices (all share one allocation).
            let arena = crate::fourth_mode_hw::SharedTrunkArena::mount(w(27), 4, 8)?;
            if !arena.zero_duplication() {
                return Err(bad("shared trunk was duplicated"));
            }
            tile(arena.slices[2].trunk.to_vec())
        }
        GridTopic::MerkleVerify => {
            // The tile is the payload as returned by per-page verification against both Merkle roots.
            let data: Vec<u8> = w(28).iter().flat_map(|v| v.to_le_bytes()).collect();
            let tree = crate::fourth_mode_hw::MerkleTree4k::build(&data)?;
            let mut page = data.clone();
            page.resize(4096, 0);
            if !crate::fourth_mode_hw::verify_page(
                0,
                &page,
                &tree.proof(0)?,
                &tree.sha_root(),
                &tree.blake3_root(),
            ) {
                return Err(bad("merkle verification failed"));
            }
            tile(
                page[..D * D * 4]
                    .as_chunks::<4>()
                    .0
                    .iter()
                    .map(|c| f32::from_le_bytes([c[0], c[1], c[2], c[3]]))
                    .collect(),
            )
        }
        GridTopic::SsmHandoff => {
            let ssm = crate::fourth_mode_core::DiagonalSsm {
                a: vec![0.9; D],
                b: prng(seed ^ 15, D),
                c: prng(seed ^ 16, D),
            };
            let mut st = vec![0f32; D];
            let xs = prng(seed ^ 17, D);
            let mut rows = Vec::with_capacity(D * D);
            for x in xs {
                ssm.run_section(&[x], &mut st)?;
                // Each row is the state handed to the next section.
                let bytes = crate::fourth_mode_core::DiagonalSsm::export_state(&st)?;
                rows.extend(crate::fourth_mode_core::DiagonalSsm::import_state(
                    &bytes, D,
                )?);
            }
            tile(rows)
        }
        GridTopic::NxDeltaOverlay => {
            let base: Vec<u8> = w(18).iter().flat_map(|v| v.to_le_bytes()).collect();
            let mut o =
                crate::fourth_mode_core::NxDeltaOverlay::new(hex::encode(Sha256::digest(&base)));
            o.append("t", 0, &0.5f32.to_le_bytes())?;
            o.append("t", 4 * 17, &(-0.25f32).to_le_bytes())?;
            let read = o.read_tensor("t", &base)?;
            tile(
                read.as_chunks::<4>()
                    .0
                    .iter()
                    .map(|c| f32::from_le_bytes([c[0], c[1], c[2], c[3]]))
                    .collect(),
            )
        }
        GridTopic::Matryoshka => {
            let c = cells(19)?;
            let x = prng(seed ^ 20, D * 4);
            let mut rows = Vec::new();
            for (k, cell) in c.iter().take(4).enumerate() {
                for f in [0.25f32, 0.5, 0.75, 1.0] {
                    let y = nx::execute_matryoshka_fractional_cell(&x, cell, f)
                        .map_err(RuntimeError::from)?;
                    rows.extend_from_slice(&y[..D]);
                }
                let _ = k;
            }
            tile(rows)
        }
        GridTopic::Waterfall => {
            // Cells start on the cold tier; a hot subset is read repeatedly so it rises to L1/L2. The tile is
            // the first 16 dims of 16 cell centroids as read back THROUGH the cache (all three tiers).
            use crate::fourth_mode_pcie::{MemColdStore, Tier, WaterfallCache};
            let c = cells(29)?;
            let mut cache = WaterfallCache::new(4, 6, Box::new(MemColdStore::default()))?;
            let enc = |cell: &nx::CellMajorMicroCell| -> Vec<u8> {
                cell.concept_centroid[..D]
                    .iter()
                    .flat_map(|v| v.to_le_bytes())
                    .collect()
            };
            for (i, cell) in c.iter().take(D).enumerate() {
                cache.insert_cold(i as u32, &enc(cell))?;
            }
            for round in 0..3 {
                for i in 0..D as u32 {
                    cache.observe(
                        i,
                        if i < 4 {
                            1.0
                        } else if i < 10 {
                            0.5
                        } else {
                            0.01
                        } + round as f32 * 0.0,
                    );
                    let _ = cache.get(i)?;
                }
            }
            if cache.tier_of(0) != Some(Tier::L1Device) {
                return Err(bad("hot cell did not reach the device tier"));
            }
            let mut out = Vec::with_capacity(D * D);
            for i in 0..D as u32 {
                out.extend(
                    cache
                        .get(i)?
                        .as_chunks::<4>()
                        .0
                        .iter()
                        .map(|b| f32::from_le_bytes([b[0], b[1], b[2], b[3]])),
                );
            }
            tile(out)
        }
        GridTopic::WebGpuPaging => {
            // SECURITY (GPU safety GS-1): errors without creating anything unless the person opted in.
            let bytes: Vec<u8> = w(30).iter().flat_map(|v| v.to_le_bytes()).collect();
            let got = crate::fourth_mode_webgpu_paging::gpu_paged_bytes(&bytes)?;
            tile(
                got.as_chunks::<4>()
                    .0
                    .iter()
                    .map(|c| f32::from_le_bytes([c[0], c[1], c[2], c[3]]))
                    .collect(),
            )
        }
        GridTopic::SwizzleProfiles => {
            let t = crate::fourth_mode_core::swizzle_rows(
                &w(21),
                D,
                D,
                crate::fourth_mode_core::SwizzleProfile::Avx2,
            )?;
            tile(t.data)
        }
        GridTopic::Carving => {
            let c = cells(22)?;
            let q = c[3].concept_centroid.clone();
            let carved = nx::carve_submodel_cells(&c, &q, D);
            if carved.len() != D {
                return Err(bad("carve returned fewer cells than requested"));
            }
            tile(
                carved
                    .iter()
                    .flat_map(|c| c.concept_centroid[..D].to_vec())
                    .collect(),
            )
        }
        GridTopic::SuperWeightCoo => {
            // Dense view of the outlier lane: a ternary-scaled matrix plus exact COO residuals.
            let mut base = w(23);
            base[5] = 9.0;
            base[77] = -7.5;
            base[200] = 6.25;
            let c = nx::compile_ffn_to_cell_major(
                0,
                D,
                D,
                D,
                &base,
                &w(24),
                &w(25),
                "lineage",
                "Apache-2.0",
            )
            .map_err(RuntimeError::from)?;
            let mut dense = vec![0f32; D * D];
            for sw in c
                .iter()
                .flat_map(|c| c.super_weights.iter())
                .filter(|s| s.matrix_id == 0)
            {
                dense[sw.local_row as usize * D + sw.col as usize] += sw.residual_fp32;
            }
            for (d, b) in dense.iter_mut().zip(&base) {
                *d += b * 0.01;
            }
            tile(dense)
        }
        GridTopic::CasPool => {
            let mut pool = crate::fourth_mode_core::CasCellPool::new();
            let a = w(26);
            let bytes: Vec<u8> = a.iter().flat_map(|v| v.to_le_bytes()).collect();
            let k1 = pool.insert(&bytes);
            let k2 = pool.insert(&bytes); // same payload from a second model: stored once
            if k1 != k2 || pool.unique_blobs() != 1 {
                return Err(bad("cas pool did not deduplicate"));
            }
            let got = pool.get(&k1)?;
            tile(
                got.as_chunks::<4>()
                    .0
                    .iter()
                    .map(|c| f32::from_le_bytes([c[0], c[1], c[2], c[3]]))
                    .collect(),
            )
        }
    }
}

// =============================================================================
// Part A: techniques
// =============================================================================

/// T0 Dynamic sub-budget clamping: largest slice size in 0.25B steps within 0.25..=64 B whose bytes
/// (`slice_b * bytes_per_b`) fit in `free_bytes`. `None` when even 0.25B does not fit (fail closed).
pub fn sub_budget_clamp(requested_b: f64, free_bytes: u64, bytes_per_b: f64) -> Option<f64> {
    if !requested_b.is_finite() || !bytes_per_b.is_finite() || bytes_per_b <= 0.0 {
        return None;
    }
    let fit = (free_bytes as f64 / bytes_per_b).min(requested_b).min(64.0);
    let stepped = (fit * 4.0).floor() / 4.0;
    (stepped >= 0.25).then_some(stepped)
}

/// T3 Per-cell activation telemetry header: per-row mean and variance recorded at compile time.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CellTelemetryHeader {
    pub mean: Vec<f32>,
    pub var: Vec<f32>,
}

pub fn telemetry_header(t: &TopicTile) -> CellTelemetryHeader {
    let mut mean = Vec::with_capacity(t.rows);
    let mut var = Vec::with_capacity(t.rows);
    for r in 0..t.rows {
        let row = t.row(r);
        let m = row.iter().sum::<f32>() / row.len() as f32;
        mean.push(m);
        var.push(row.iter().map(|v| (v - m) * (v - m)).sum::<f32>() / row.len() as f32);
    }
    CellTelemetryHeader { mean, var }
}

/// Rows whose runtime activation deviates more than `z` standard deviations from the header mean.
pub fn out_of_distribution_rows(h: &CellTelemetryHeader, activation: &[f32], z: f32) -> Vec<usize> {
    activation
        .iter()
        .enumerate()
        .filter(|(i, a)| {
            h.mean
                .get(*i)
                .zip(h.var.get(*i))
                .map(|(m, v)| (*a - m).abs() > z * v.sqrt().max(1e-6))
                .unwrap_or(false)
        })
        .map(|(i, _)| i)
        .collect()
}

/// T4 Shared RoPE lookup arena: sin/cos computed once and shared (Arc) by every concurrent slice.
#[derive(Debug, Clone)]
pub struct RopeArena {
    pub dim: usize,
    pub table: Arc<Vec<(f32, f32)>>,
}

impl RopeArena {
    pub fn new(max_pos: usize, dim: usize, base: f32) -> Result<Self> {
        if dim == 0 || !dim.is_multiple_of(2) || max_pos == 0 || max_pos * dim > 1 << 26 {
            return Err(bad("rope: even dim and bounded size required"));
        }
        let mut t = Vec::with_capacity(max_pos * dim / 2);
        for p in 0..max_pos {
            for i in 0..dim / 2 {
                let theta = p as f64 / (base as f64).powf(2.0 * i as f64 / dim as f64);
                t.push((theta.sin() as f32, theta.cos() as f32));
            }
        }
        Ok(Self {
            dim,
            table: Arc::new(t),
        })
    }
    /// Rotates pairs `(x[2i], x[2i+1])` by the position's angles.
    pub fn apply(&self, x: &mut [f32], pos: usize) -> Result<()> {
        if x.len() != self.dim || (pos + 1) * self.dim / 2 > self.table.len() {
            return Err(bad("rope: shape or position"));
        }
        for i in 0..self.dim / 2 {
            let (s, c) = self.table[pos * self.dim / 2 + i];
            let (a, b) = (x[2 * i], x[2 * i + 1]);
            x[2 * i] = a * c - b * s;
            x[2 * i + 1] = a * s + b * c;
        }
        Ok(())
    }
}

/// T5 Rank-8 residual tail: the residual `tile - dequant(ternary(tile))`, its rank-r factors, and the
/// rows (top 5%, at least one) whose residual norm is largest (the "KL-sensitive" cells that get it).
pub fn residual_tail(
    t: &TopicTile,
    rank: usize,
) -> Result<(
    Vec<f32>,
    crate::fourth_mode_core::LowRankResidual,
    Vec<usize>,
)> {
    let codes = t.ternary_codes();
    let mean = t.data.iter().map(|v| v.abs()).sum::<f32>() / t.data.len().max(1) as f32;
    let s = if mean > 0.0 { mean } else { 1.0 };
    let residual: Vec<f32> = t
        .data
        .iter()
        .zip(&codes)
        .map(|(v, &q)| v - q as f32 * s)
        .collect();
    let lr = crate::fourth_mode_core::low_rank_residual(&residual, t.rows, t.cols, rank, 60)?;
    let mut norms: Vec<(usize, f32)> = (0..t.rows)
        .map(|r| {
            (
                r,
                residual[r * t.cols..(r + 1) * t.cols]
                    .iter()
                    .map(|v| v * v)
                    .sum(),
            )
        })
        .collect();
    norms.sort_by(|a, b| b.1.total_cmp(&a.1).then(a.0.cmp(&b.0)));
    let k = (t.rows * 5).div_ceil(100).max(1);
    Ok((
        residual,
        lr,
        norms.into_iter().take(k).map(|(r, _)| r).collect(),
    ))
}

/// T7 Integer accumulator lock: symmetric i8 quantisation of a row (scale = max|x| / 127).
pub fn quantize_i8(v: &[f32]) -> (Vec<i8>, f32) {
    let m = v.iter().fold(0f32, |a, b| a.max(b.abs()));
    let s = if m > 0.0 { m / 127.0 } else { 1.0 };
    (
        v.iter()
            .map(|x| (x / s).round().clamp(-127.0, 127.0) as i8)
            .collect(),
        s,
    )
}

/// T8 Polyglot envelope: the tile as a standard safetensors file (readable by HF `safe_open`) with
/// the NEXUS topic in `__metadata__`, written by the existing SafeTensors-NX page-aligned writer.
pub fn polyglot_envelope(t: &TopicTile) -> Result<Vec<u8>> {
    use nexus_ollama::safetensors_nx as nx;
    let mut meta = std::collections::BTreeMap::new();
    meta.insert("nexus_topic".to_string(), format!("{:?}", t.topic));
    nx::write_safetensors_nx_page_aligned(
        &[nx::SafetensorsNxEntry {
            name: "tile".into(),
            dtype: "F32".into(),
            shape: vec![t.rows, t.cols],
            data: t.to_bytes(),
        }],
        &meta,
    )
    .map_err(RuntimeError::from)
}

/// T11 `.nxwarm` snapshot: magic | JSON | SHA-256. Restore verifies the tag (CWE-345).
pub fn warm_snapshot<T: Serialize>(state: &T) -> Result<Vec<u8>> {
    let mut v = b"NXWARM1\n".to_vec();
    v.extend(serde_json::to_vec(state)?);
    let tag = Sha256::digest(&v);
    v.extend_from_slice(&tag);
    Ok(v)
}

pub fn warm_restore<T: DeserializeOwned>(bytes: &[u8]) -> Result<T> {
    if bytes.len() < 40 || !bytes.starts_with(b"NXWARM1\n") || bytes.len() > 256 * 1024 * 1024 {
        return Err(bad("not a .nxwarm snapshot"));
    }
    let (body, tag) = bytes.split_at(bytes.len() - 32);
    if Sha256::digest(body).as_slice() != tag {
        return Err(bad(".nxwarm integrity tag mismatch"));
    }
    Ok(serde_json::from_slice(&body[8..])?)
}

/// T12 Neural RAID parity across equal-length row stripes; recovers any one lost row.
pub fn row_parity(rows: &[Vec<u8>]) -> Result<Vec<u8>> {
    let n = rows
        .first()
        .map(|r| r.len())
        .ok_or_else(|| bad("parity: no rows"))?;
    if rows.iter().any(|r| r.len() != n) {
        return Err(bad("parity: rows must be equal length"));
    }
    let mut p = vec![0u8; n];
    for r in rows {
        for (a, b) in p.iter_mut().zip(r) {
            *a ^= b;
        }
    }
    Ok(p)
}

pub fn recover_row(rows: &[Vec<u8>], lost: usize, parity: &[u8]) -> Result<Vec<u8>> {
    if lost >= rows.len() {
        return Err(bad("parity: lost index"));
    }
    let mut out = parity.to_vec();
    for (i, r) in rows.iter().enumerate() {
        if i != lost {
            if r.len() != out.len() {
                return Err(bad("parity: length"));
            }
            for (a, b) in out.iter_mut().zip(r) {
                *a ^= b;
            }
        }
    }
    Ok(out)
}

/// T15 Mid-sentence elastic upscaling: next slice size for a token given its predictive entropy (nats).
/// Doubles from `base_b` for every `step_nats` of entropy above `threshold`, capped at `max_b` (1B -> 8B).
pub fn elastic_slice_for_entropy(
    entropy: f32,
    base_b: f64,
    max_b: f64,
    threshold: f32,
    step_nats: f32,
) -> f64 {
    if !entropy.is_finite() || entropy <= threshold || step_nats <= 0.0 {
        return base_b;
    }
    let k = ((entropy - threshold) / step_nats).ceil() as i32;
    (base_b * 2f64.powi(k.clamp(0, 30))).min(max_b)
}

/// Softmax entropy (nats) of logits.
pub fn softmax_entropy(logits: &[f32]) -> f32 {
    let m = logits.iter().cloned().fold(f32::NEG_INFINITY, f32::max);
    let e: Vec<f32> = logits.iter().map(|l| (l - m).exp()).collect();
    let z: f32 = e.iter().sum();
    -e.iter()
        .map(|x| x / z)
        .filter(|p| *p > 0.0)
        .map(|p| p * p.ln())
        .sum::<f32>()
}

/// T18 RCU cell: readers take an `Arc` snapshot; a writer publishes a new version atomically. A
/// reader holding the old snapshot keeps a consistent view (no torn reads, CWE-362).
#[derive(Debug)]
pub struct RcuCell<T> {
    inner: RwLock<(u64, Arc<T>)>,
}

impl<T> RcuCell<T> {
    pub fn new(v: T) -> Self {
        Self {
            inner: RwLock::new((0, Arc::new(v))),
        }
    }
    pub fn load(&self) -> (u64, Arc<T>) {
        let g = self.inner.read().unwrap_or_else(|e| e.into_inner());
        (g.0, Arc::clone(&g.1))
    }
    pub fn publish(&self, v: T) -> u64 {
        let mut g = self.inner.write().unwrap_or_else(|e| e.into_inner());
        g.0 += 1;
        g.1 = Arc::new(v);
        g.0
    }
}

/// T19 Clean-page-first eviction: evicts clean (read-only) pages before dirty ones so SSD write-back
/// only happens when no clean candidate is left. Within a class, least recently used goes first.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CachedPage {
    pub id: usize,
    pub dirty: bool,
    pub last_use: u64,
}

/// Returns `(evicted ids, write-backs)`.
pub fn evict_clean_first(pages: &mut Vec<CachedPage>, k: usize) -> (Vec<usize>, usize) {
    pages.sort_by(|a, b| {
        a.dirty
            .cmp(&b.dirty)
            .then(a.last_use.cmp(&b.last_use))
            .then(a.id.cmp(&b.id))
    });
    let k = k.min(pages.len());
    let gone: Vec<CachedPage> = pages.drain(..k).collect();
    (
        gone.iter().map(|p| p.id).collect(),
        gone.iter().filter(|p| p.dirty).count(),
    )
}

// =============================================================================
// Part B: cross-cutting qualities over any serde state
// =============================================================================

/// Q0 Binary wire frame: `"NXF1" | kind u16 LE | len u32 LE | payload | 8-byte SHA-256 prefix`.
/// `decode_frame` returns a borrowed payload slice (no copy) after checking every field.
pub const FRAME_MAX_PAYLOAD: usize = 16 * 1024 * 1024;

pub fn encode_frame<T: Serialize>(kind: u16, state: &T) -> Result<Vec<u8>> {
    let payload = serde_json::to_vec(state)?;
    if payload.len() > FRAME_MAX_PAYLOAD {
        return Err(bad("frame payload too large"));
    }
    let mut f = Vec::with_capacity(payload.len() + 18);
    f.extend_from_slice(b"NXF1");
    f.extend_from_slice(&kind.to_le_bytes());
    f.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    f.extend_from_slice(&payload);
    let d = Sha256::digest(&f);
    f.extend_from_slice(&d[..8]);
    Ok(f)
}

pub fn decode_frame(bytes: &[u8], expected_kind: u16) -> Result<&[u8]> {
    if bytes.len() < 18 || &bytes[..4] != b"NXF1" {
        return Err(bad("frame: bad magic or too short"));
    }
    let kind = u16::from_le_bytes([bytes[4], bytes[5]]);
    let len = u32::from_le_bytes([bytes[6], bytes[7], bytes[8], bytes[9]]) as usize;
    if kind != expected_kind {
        return Err(bad("frame: unexpected kind"));
    }
    if len > FRAME_MAX_PAYLOAD || bytes.len() != 10 + len + 8 {
        return Err(bad("frame: length mismatch"));
    }
    let d = Sha256::digest(&bytes[..10 + len]);
    if d[..8] != bytes[10 + len..] {
        return Err(bad("frame: checksum mismatch"));
    }
    Ok(&bytes[10..10 + len])
}

pub fn decode_frame_state<T: DeserializeOwned>(bytes: &[u8], kind: u16) -> Result<T> {
    Ok(serde_json::from_slice(decode_frame(bytes, kind)?)?)
}

/// Q1 Pre-execution invariant gate: runs the topic's invariant check before `exec`; a state that
/// fails is never executed (fail closed, SI-10).
pub fn gated_execute<T, R>(
    state: &T,
    invariant: impl Fn(&T) -> Result<()>,
    exec: impl FnOnce(&T) -> R,
) -> Result<R> {
    invariant(state)?;
    Ok(exec(state))
}

/// Q2 Provenance binding: Ed25519 signature over SHA-256 of the state's canonical JSON.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProvenanceBinding {
    pub state_sha256: String,
    pub public_key_hex: String,
    pub signature_hex: String,
}

fn provenance_digest<T: Serialize>(state: &T) -> Result<[u8; 32]> {
    // serde_json::Value orders object keys (BTreeMap) so the digest is canonical.
    let canon = serde_json::to_vec(&serde_json::to_value(state)?)?;
    let mut h = Sha256::new();
    h.update(b"NEXUS-FM-PROVENANCE-V1\n");
    h.update(&canon);
    Ok(h.finalize().into())
}

pub fn bind_provenance<T: Serialize>(state: &T, pkcs8: &[u8]) -> Result<ProvenanceBinding> {
    use ring::signature::{Ed25519KeyPair, KeyPair};
    let kp = Ed25519KeyPair::from_pkcs8(pkcs8)
        .map_err(|_| RuntimeError::Security("bad Ed25519 key".into()))?;
    let d = provenance_digest(state)?;
    Ok(ProvenanceBinding {
        state_sha256: hex::encode(d),
        public_key_hex: hex::encode(kp.public_key().as_ref()),
        signature_hex: hex::encode(kp.sign(&d).as_ref()),
    })
}

pub fn verify_provenance<T: Serialize>(
    state: &T,
    b: &ProvenanceBinding,
    trusted_key_hex: &str,
) -> Result<()> {
    use ring::signature::{UnparsedPublicKey, ED25519};
    if b.public_key_hex != trusted_key_hex {
        return Err(RuntimeError::Security(
            "provenance: untrusted signer".into(),
        ));
    }
    let d = provenance_digest(state)?;
    if hex::encode(d) != b.state_sha256 {
        return Err(RuntimeError::Security(
            "provenance: state changed since signing".into(),
        ));
    }
    let pk = hex::decode(&b.public_key_hex).map_err(|_| bad("hex"))?;
    let sig = hex::decode(&b.signature_hex).map_err(|_| bad("hex"))?;
    UnparsedPublicKey::new(&ED25519, pk)
        .verify(&d, &sig)
        .map_err(|_| RuntimeError::Security("provenance: bad signature".into()))
}

/// Q3 Bounded memory + worst-case latency SLA.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct BoundedSla {
    pub max_state_bytes: usize,
    pub max_steps: usize,
    pub deadline_ms: u64,
}

impl BoundedSla {
    /// Refuses a state whose serialized size exceeds the bound (CWE-400).
    pub fn admit<T: Serialize>(&self, state: &T) -> Result<usize> {
        let n = serde_json::to_vec(state)?.len();
        if n > self.max_state_bytes {
            return Err(bad(format!(
                "SLA: state is {n} bytes, bound {}",
                self.max_state_bytes
            )));
        }
        Ok(n)
    }
    /// Runs up to `steps` steps; refuses more than `max_steps`; stops with an error when the
    /// deadline passes (checked after every step, so the overrun is at most one step).
    pub fn run<T>(
        &self,
        state: &mut T,
        steps: usize,
        mut step: impl FnMut(&mut T),
    ) -> Result<usize> {
        if steps > self.max_steps {
            return Err(bad("SLA: step budget exceeded"));
        }
        let t = std::time::Instant::now();
        for i in 0..steps {
            step(state);
            if t.elapsed().as_millis() as u64 > self.deadline_ms {
                return Err(bad(format!("SLA: deadline passed after {} steps", i + 1)));
            }
        }
        Ok(steps)
    }
}

/// Q4 Savepoints with rollback and crash recovery. Savepoints are JSON snapshots; `persist` writes
/// the latest one atomically (temp + fsync + rename) so a crash can recover it.
pub struct Savepoints<T> {
    stack: Vec<serde_json::Value>,
    _t: std::marker::PhantomData<T>,
}

impl<T: Serialize + DeserializeOwned> Savepoints<T> {
    pub fn new() -> Self {
        Self {
            stack: Vec::new(),
            _t: std::marker::PhantomData,
        }
    }
    /// Records a savepoint and returns its id (bounded to 4096 savepoints, CWE-400).
    pub fn savepoint(&mut self, state: &T) -> Result<usize> {
        if self.stack.len() >= 4096 {
            return Err(bad("too many savepoints"));
        }
        self.stack.push(serde_json::to_value(state)?);
        Ok(self.stack.len() - 1)
    }
    /// Restores savepoint `id` and discards later ones.
    pub fn rollback_to(&mut self, id: usize) -> Result<T> {
        let v = self
            .stack
            .get(id)
            .cloned()
            .ok_or_else(|| bad("unknown savepoint"))?;
        self.stack.truncate(id + 1);
        Ok(serde_json::from_value(v)?)
    }
    pub fn persist_latest(&self, path: &Path) -> Result<()> {
        use std::io::Write;
        let v = self.stack.last().ok_or_else(|| bad("no savepoint"))?;
        let tmp = path.with_extension("tmp");
        let mut f = std::fs::File::create(&tmp)?;
        f.write_all(&warm_snapshot(v)?)?;
        f.sync_all()?;
        std::fs::rename(&tmp, path)?;
        Ok(())
    }
    /// After a crash: load the last persisted savepoint (a leftover `.tmp` is ignored).
    pub fn recover(path: &Path) -> Result<T> {
        let v: serde_json::Value = warm_restore(&std::fs::read(path)?)?;
        Ok(serde_json::from_value(v)?)
    }
}

impl<T: Serialize + DeserializeOwned> Default for Savepoints<T> {
    fn default() -> Self {
        Self::new()
    }
}

/// Q7 Canary regression guard: a candidate replaces the current version only if it reproduces every
/// canary's expected output; otherwise the current version stays (self-healing fallback).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CanaryReport {
    pub accepted: bool,
    pub failed_canaries: Vec<usize>,
}

pub fn canary_guard<T: Clone, I, O: PartialEq>(
    current: &T,
    candidate: &T,
    canaries: &[(I, O)],
    eval: impl Fn(&T, &I) -> O,
) -> (T, CanaryReport) {
    let failed: Vec<usize> = canaries
        .iter()
        .enumerate()
        .filter(|(_, (i, o))| eval(candidate, i) != *o)
        .map(|(k, _)| k)
        .collect();
    if failed.is_empty() {
        (
            candidate.clone(),
            CanaryReport {
                accepted: true,
                failed_canaries: failed,
            },
        )
    } else {
        (
            current.clone(),
            CanaryReport {
                accepted: false,
                failed_canaries: failed,
            },
        )
    }
}

/// Convenience: a unique temp directory for savepoint / striping tests (process id + label).
pub fn scratch_dir(label: &str) -> Result<PathBuf> {
    if !label
        .bytes()
        .all(|c| c.is_ascii_alphanumeric() || c == b'_')
    {
        return Err(bad("scratch label"));
    }
    let d = std::env::temp_dir().join(format!("nexus_fm_{label}_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d)?;
    Ok(d)
}
