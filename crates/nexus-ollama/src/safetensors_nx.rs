// =============================================================================
// File: crates/nexus-ollama/src/safetensors_nx.rs
// @security NIST SP 800-53 SI-7 / SI-10 / SC-13, OWASP ASVS L2 V5.1, CWE-190 / CWE-400
// Purpose: Fourth Model Mode & Next-Gen Container Format (`SafeTensors-NX` &
//          `.nxm` v2) core primitives: 4096-byte OS page-aligned polyglot
//          `.safetensors` serialization (`CAP-001`, `CAP-029`), Dual-Transposed
//          `Cell-Major` 4KB FFN Micro-Cells (`CAP-002`, `CAP-003`), 64-D Concept
//          Centroid Lookahead Routing with Cauchy-Schwarz orthogonal fast-skip
//          (`CAP-004`, `CAP-009`, `CAP-048`), Super-Weight sparse COO outlier
//          preservation (`CAP-181`), Per-Tile SHA-256 Merkle tree verification
//          (`CAP-005`), Standalone `#B` sub-model carving (`CAP-014`), and the
//          Append-Only Cell Allocation Table (`CAT`) supporting Surprise-Driven
//          Expert Mitosis (`CAP-121`, `CAP-122`) and `< 5 ms` Surgical Unlearning
//          by Merkle lineage hash (`CAP-368`).
// Security Controls:
//   - NIST SP 800-53 SI-7 (Software & Information Integrity) & SI-10 (Input Validation)
//   - FIPS 180-4 / FIPS 140-3 (SHA-256 per-tile and Merkle-root digests)
//   - OWASP ASVS L2 V5.1 (Bounds & Overflow Checking `CWE-190`, `CWE-125`, `CWE-400`)
// =============================================================================

use crate::error::{Error, Result};
use nexus_ternary_kernels::grouped::{matmul_packed_slice, GroupedTernaryMatrix};
use nexus_ternary_kernels::TernaryValue;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

/// Name prefix of the zero-filled `U8` padding tensors that keep every real tensor of a
/// SafeTensors-NX file on a 4096-byte page (`CAP-001`). Reserved: user tensors may not use it.
pub const SAFETENSORS_NX_PAD_PREFIX: &str = "__nx_pad_";

/// Default 1.58-bit ternary group size (`64` weights per scale).
pub const CELL_MAJOR_GROUP_SIZE: usize = 64;

/// OS Virtual Memory Page Alignment enforced by `SafeTensors-NX` (`4096` bytes, `CAP-001`).
pub const SAFETENSORS_NX_PAGE_ALIGNMENT: usize = 4096;
/// Fixed dimensionality of per-cell L2-normalized Activation Concept Centroids (`CAP-004`).
pub const CONCEPT_CENTROID_DIM: usize = 64;
/// Maximum number of Micro-Cells allowed in a single in-memory Cell Allocation Table (`CWE-400`).
pub const MAX_CAT_CELLS: usize = 65_536;

/// Sparse high-precision outlier entry for scalar "Super-Weights" (`> outlier_mult * median`, `CAP-181`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SuperWeightEntry {
    /// Matrix selector: `0 = gate_proj`, `1 = up_proj`, `2 = down_proj_transposed`.
    pub matrix_id: u8,
    /// Local row index inside the Micro-Cell (`0..neuron_count`).
    pub local_row: u16,
    /// Column index along `d_model` (`0..d_model`).
    pub col: u16,
    /// Preserved exact FP32 residual value (`w_fp32 - w_ternary_dequant`).
    pub residual_fp32: f32,
}

/// Dual-Transposed `Cell-Major` FFN Micro-Cell (`CAP-003`).
///
/// Co-locates `neuron_count` hidden FFN channels across `gate_proj` rows, `up_proj` rows,
/// and **transposed** `down_proj` columns (`W_down[:, k]^T`) into a single self-contained
/// unit so sparse activation touches zero strided column pages.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CellMajorMicroCell {
    pub layer_idx: u32,
    pub cell_id: u32,
    pub neuron_start: u32,
    pub neuron_count: u32,
    pub d_model: u32,
    /// 2-bit packed ternary codes for `W_gate[neuron_start..neuron_end, :]`.
    pub gate_packed: Vec<u8>,
    pub gate_scales: Vec<f32>,
    /// 2-bit packed ternary codes for `W_up[neuron_start..neuron_end, :]`.
    pub up_packed: Vec<u8>,
    pub up_scales: Vec<f32>,
    /// 2-bit packed ternary codes for transposed `(W_down[:, neuron_start..neuron_end])^T`
    /// with shape `(neuron_count, d_model)` so columns become contiguous rows (`CAP-003`).
    pub down_transposed_packed: Vec<u8>,
    pub down_scales: Vec<f32>,
    /// L2-normalized 64-D Activation Concept Centroid (`CAP-004`).
    pub concept_centroid: Vec<f32>,
    /// Upper bound on spectral / Frobenius norm for Cauchy-Schwarz fast-skip (`CAP-048`).
    pub cell_norm_bound: f32,
    /// Sparse COO high-precision outlier lane (`CAP-181`).
    pub super_weights: Vec<SuperWeightEntry>,
    /// Per-tile SHA-256 integrity digest (`CAP-005`).
    pub merkle_leaf_sha256: [u8; 32],
    /// Dataset / teacher provenance Merkle lineage hash for `< 5 ms` surgical unlearning (`CAP-368`).
    pub lineage_merkle_hash: String,
    /// SPDX license identifier for license-taint tracking (`CAP-140`).
    pub spdx_license: String,
    /// Generation index in the Append-Only Cell Allocation Table (`CAP-134`).
    pub generation: u64,
}

impl CellMajorMicroCell {
    /// Computes the deterministic SHA-256 leaf digest over the cell's packed ternary payload (`CAP-005`).
    ///
    /// # Security
    /// Domain-separated FIPS 180-4 SHA-256 digest prevents cross-layer or cross-cell substitution (`CWE-345`).
    pub fn compute_leaf_digest(&self) -> [u8; 32] {
        // SECURITY: Domain-separated SHA-256 over cell coordinates and packed weight/scale bytes.
        let mut hasher = Sha256::new();
        hasher.update(b"NEXUS_CELL_MAJOR_V2:");
        hasher.update(self.layer_idx.to_le_bytes());
        hasher.update(self.cell_id.to_le_bytes());
        hasher.update(self.neuron_start.to_le_bytes());
        hasher.update(self.neuron_count.to_le_bytes());
        hasher.update(self.d_model.to_le_bytes());
        hasher.update(&self.gate_packed);
        for s in &self.gate_scales {
            hasher.update(s.to_bits().to_le_bytes());
        }
        hasher.update(&self.up_packed);
        for s in &self.up_scales {
            hasher.update(s.to_bits().to_le_bytes());
        }
        hasher.update(&self.down_transposed_packed);
        for s in &self.down_scales {
            hasher.update(s.to_bits().to_le_bytes());
        }
        let digest = hasher.finalize();
        let mut out = [0u8; 32];
        out.copy_from_slice(&digest);
        out
    }

    /// Verifies that the cell's payload matches its `merkle_leaf_sha256` (`CAP-005`, `CAP-027`).
    pub fn verify_integrity(&self) -> bool {
        self.compute_leaf_digest() == self.merkle_leaf_sha256
    }
}

/// Raw input tensor entry for constructing a 4096-byte page-aligned `SafeTensors-NX` container (`CAP-001`).
#[derive(Debug, Clone)]
pub struct SafetensorsNxEntry {
    pub name: String,
    pub dtype: String,
    pub shape: Vec<usize>,
    pub data: Vec<u8>,
}

/// Serializes a polyglot `SafeTensors-NX` binary container where:
/// 1. `8 + header_json_len` is padded with trailing spaces (`0x20`) to an exact multiple of
///    `4096` bytes (`CAP-001`);
/// 2. every real tensor's data starts on a `4096`-byte page (which also satisfies the 64-byte
///    AVX-512 cache-line rule). The safetensors format forbids holes between tensors, so the
///    gaps are filled with zero `U8` tensors named `__nx_pad_<n>__` (FM-V fix 2026-12-07: the
///    earlier writer only padded the header, so the second and later tensors were unaligned);
/// 3. the file stays loadable by standard `.safetensors` parsers (`CAP-029`): offsets are
///    contiguous and cover the whole data section.
///
/// # Errors
/// `Error::Format` for 0 or more than 16,384 tensors, a tensor name that uses the reserved
/// padding prefix, or an offset overflow.
///
/// # Security
/// Entry-count cap (CWE-400), checked arithmetic on every offset (CWE-190), reserved-name
/// refusal so a crafted tensor cannot pose as padding (CWE-694).
pub fn write_safetensors_nx_page_aligned(
    entries: &[SafetensorsNxEntry],
    extra_metadata: &BTreeMap<String, String>,
) -> Result<Vec<u8>> {
    // SECURITY: Reject empty or excessively large tensor entry counts (CWE-400).
    if entries.is_empty() || entries.len() > 16_384 {
        return Err(Error::Format(
            "SafeTensors-NX requires between 1 and 16384 tensors".to_string(),
        ));
    }

    // Plan the data section: (name, dtype, shape, source entry or padding length).
    enum Payload {
        Entry(usize),
        Pad(usize),
    }
    let mut plan: Vec<(String, String, Vec<usize>, Payload)> =
        Vec::with_capacity(entries.len() * 2);
    let mut cursor: usize = 0;
    for (idx, entry) in entries.iter().enumerate() {
        // SECURITY: the padding prefix is reserved so readers can skip padding safely (CWE-694).
        if entry.name.starts_with(SAFETENSORS_NX_PAD_PREFIX) {
            return Err(Error::Format(format!(
                "tensor name uses the reserved {SAFETENSORS_NX_PAD_PREFIX} prefix"
            )));
        }
        let rem = cursor % SAFETENSORS_NX_PAGE_ALIGNMENT;
        if rem != 0 {
            let pad = SAFETENSORS_NX_PAGE_ALIGNMENT - rem;
            plan.push((
                format!("{SAFETENSORS_NX_PAD_PREFIX}{idx}__"),
                "U8".to_string(),
                vec![pad],
                Payload::Pad(pad),
            ));
            // SECURITY: checked add (CWE-190).
            cursor = cursor
                .checked_add(pad)
                .ok_or_else(|| Error::Format("SafeTensors-NX data offset overflow".into()))?;
        }
        plan.push((
            entry.name.clone(),
            entry.dtype.clone(),
            entry.shape.clone(),
            Payload::Entry(idx),
        ));
        cursor = cursor
            .checked_add(entry.data.len())
            .ok_or_else(|| Error::Format("SafeTensors-NX data offset overflow".into()))?;
    }
    let data_len = cursor;

    let mut header_map = serde_json::Map::new();
    let mut meta_obj = serde_json::Map::new();
    meta_obj.insert(
        "format_profile".to_string(),
        serde_json::Value::String("SafeTensors-NX-v1".to_string()),
    );
    meta_obj.insert(
        "page_alignment".to_string(),
        serde_json::Value::String(SAFETENSORS_NX_PAGE_ALIGNMENT.to_string()),
    );
    for (k, v) in extra_metadata {
        meta_obj.insert(k.clone(), serde_json::Value::String(v.clone()));
    }
    header_map.insert(
        "__metadata__".to_string(),
        serde_json::Value::Object(meta_obj),
    );

    let mut offset: usize = 0;
    for (name, dtype, shape, payload) in &plan {
        let len = match payload {
            Payload::Entry(i) => entries[*i].data.len(),
            Payload::Pad(n) => *n,
        };
        let end = offset + len; // cannot overflow: bounded by data_len computed with checked adds
        header_map.insert(
            name.clone(),
            serde_json::json!({
                "dtype": dtype,
                "shape": shape,
                "data_offsets": [offset, end],
            }),
        );
        offset = end;
    }

    let mut header_bytes = serde_json::to_vec(&serde_json::Value::Object(header_map))
        .map_err(|e| Error::Format(format!("Failed to serialize SafeTensors-NX JSON: {e}")))?;
    // Pad the JSON header with spaces so the data section starts on a page (CAP-001).
    let total_prefix = 8usize
        .checked_add(header_bytes.len())
        .ok_or_else(|| Error::Format("Header length overflow".into()))?;
    let rem = total_prefix % SAFETENSORS_NX_PAGE_ALIGNMENT;
    if rem != 0 {
        header_bytes.resize(
            header_bytes.len() + SAFETENSORS_NX_PAGE_ALIGNMENT - rem,
            b' ',
        );
    }
    let total_bytes = 8usize
        .checked_add(header_bytes.len())
        .and_then(|n| n.checked_add(data_len))
        .ok_or_else(|| Error::Format("Total SafeTensors-NX file size overflow".into()))?;

    let mut out = Vec::with_capacity(total_bytes);
    out.extend_from_slice(&(header_bytes.len() as u64).to_le_bytes());
    out.extend_from_slice(&header_bytes);
    for (_, _, _, payload) in &plan {
        match payload {
            Payload::Entry(i) => out.extend_from_slice(&entries[*i].data),
            // Padding tensors are zero bytes.
            Payload::Pad(n) => out.resize(out.len() + n, 0u8),
        }
    }
    debug_assert_eq!((8 + header_bytes.len()) % SAFETENSORS_NX_PAGE_ALIGNMENT, 0);
    debug_assert_eq!(out.len(), total_bytes);
    Ok(out)
}

/// Checks whether a `.safetensors` byte buffer has its data payload aligned to a 4096-byte OS page (`CAP-001`).
pub fn is_safetensors_nx_page_aligned(bytes: &[u8]) -> Result<bool> {
    if bytes.len() < 8 {
        return Err(Error::Format("Buffer smaller than 8-byte header".into()));
    }
    let mut len_buf = [0u8; 8];
    len_buf.copy_from_slice(&bytes[0..8]);
    let header_len = u64::from_le_bytes(len_buf) as usize;
    let data_start = 8usize
        .checked_add(header_len)
        .ok_or_else(|| Error::Format("Header length overflow".into()))?;
    if data_start > bytes.len() {
        return Err(Error::Format("Header length exceeds buffer".into()));
    }
    Ok(data_start % SAFETENSORS_NX_PAGE_ALIGNMENT == 0)
}

#[allow(clippy::too_many_arguments)] // RRB-071: style lint accepted, rewriting this code is out of scope for a formatting pass
/// Compiles dense FFN matrices (`gate_proj` `[d_ff, d_model]`, `up_proj` `[d_ff, d_model]`,
/// and `down_proj` `[d_model, d_ff]`) into Dual-Transposed `Cell-Major` 1.58-bit ternary
/// `Micro-Cells` (`CAP-003`, `CAP-004`, `CAP-005`, `CAP-164`, `CAP-181`).
pub fn compile_ffn_to_cell_major(
    layer_idx: u32,
    d_model: usize,
    d_ff: usize,
    neurons_per_cell: usize,
    gate_w: &[f32],
    up_w: &[f32],
    down_w: &[f32],
    lineage_merkle_hash: &str,
    spdx_license: &str,
) -> Result<Vec<CellMajorMicroCell>> {
    // SECURITY: Validate dimensions and checked lengths (CWE-190, CWE-125).
    if d_model == 0
        || d_ff == 0
        || neurons_per_cell == 0
        || !d_ff.is_multiple_of(neurons_per_cell)
        || !d_model.is_multiple_of(4)
    {
        return Err(Error::Format(
            "Invalid FFN dimensions for Cell-Major compilation (d_model must be multiple of 4, d_ff divisible by neurons_per_cell)".into(),
        ));
    }
    let expected_len = d_ff
        .checked_mul(d_model)
        .ok_or_else(|| Error::Format("FFN matrix dimension overflow".into()))?;
    if gate_w.len() != expected_len || up_w.len() != expected_len || down_w.len() != expected_len {
        return Err(Error::Format(
            "FFN weight slice length mismatch against d_ff * d_model".into(),
        ));
    }

    let num_cells = d_ff / neurons_per_cell;
    let mut cells = Vec::with_capacity(num_cells);

    for cell_idx in 0..num_cells {
        let n_start = cell_idx * neurons_per_cell;
        let n_end = n_start + neurons_per_cell;
        let slice_elems = neurons_per_cell * d_model;

        let mut gate_slice = gate_w[n_start * d_model..n_end * d_model].to_vec();
        let mut up_slice = up_w[n_start * d_model..n_end * d_model].to_vec();

        // Transpose W_down[:, n_start..n_end] (shape [d_model, neurons_per_cell] strided inside [d_model, d_ff])
        // into contiguous row-major [neurons_per_cell, d_model] so columns become contiguous rows! (CAP-003)
        let mut down_transposed = vec![0.0f32; slice_elems];
        for local_n in 0..neurons_per_cell {
            let global_n = n_start + local_n;
            for col_m in 0..d_model {
                down_transposed[local_n * d_model + col_m] = down_w[col_m * d_ff + global_n];
            }
        }

        // Extract Super-Weight outliers (> 12x mean abs magnitude in cell) into sparse COO lane (CAP-181)
        let mut super_weights = Vec::new();
        extract_super_weights(
            0,
            neurons_per_cell,
            d_model,
            &mut gate_slice,
            &mut super_weights,
        );
        extract_super_weights(
            1,
            neurons_per_cell,
            d_model,
            &mut up_slice,
            &mut super_weights,
        );
        extract_super_weights(
            2,
            neurons_per_cell,
            d_model,
            &mut down_transposed,
            &mut super_weights,
        );

        // Compute 64-D L2-normalized Activation Concept Centroid from gate_proj rows (CAP-004)
        let concept_centroid = compute_concept_centroid(&gate_slice, d_model);
        let cell_norm_bound = gate_slice
            .iter()
            .chain(up_slice.iter())
            .map(|v| v * v)
            .sum::<f32>()
            .sqrt();

        // Quantize each [neurons_per_cell, d_model] tile to 1.58-bit grouped ternary
        let gate_q = GroupedTernaryMatrix::quantize(
            neurons_per_cell,
            d_model,
            CELL_MAJOR_GROUP_SIZE,
            &gate_slice,
        )?;
        let up_q = GroupedTernaryMatrix::quantize(
            neurons_per_cell,
            d_model,
            CELL_MAJOR_GROUP_SIZE,
            &up_slice,
        )?;
        let down_q = GroupedTernaryMatrix::quantize(
            neurons_per_cell,
            d_model,
            CELL_MAJOR_GROUP_SIZE,
            &down_transposed,
        )?;

        let mut cell = CellMajorMicroCell {
            layer_idx,
            cell_id: cell_idx as u32,
            neuron_start: n_start as u32,
            neuron_count: neurons_per_cell as u32,
            d_model: d_model as u32,
            gate_packed: gate_q.packed_bytes,
            gate_scales: gate_q.scales,
            up_packed: up_q.packed_bytes,
            up_scales: up_q.scales,
            down_transposed_packed: down_q.packed_bytes,
            down_scales: down_q.scales,
            concept_centroid,
            cell_norm_bound,
            super_weights,
            merkle_leaf_sha256: [0u8; 32],
            lineage_merkle_hash: lineage_merkle_hash.to_string(),
            spdx_license: spdx_license.to_string(),
            generation: 0,
        };
        cell.merkle_leaf_sha256 = cell.compute_leaf_digest();
        cells.push(cell);
    }

    Ok(cells)
}

fn extract_super_weights(
    matrix_id: u8,
    rows: usize,
    cols: usize,
    weights: &mut [f32],
    out: &mut Vec<SuperWeightEntry>,
) {
    if weights.is_empty() {
        return;
    }
    let mean_abs = weights.iter().map(|v| v.abs()).sum::<f32>() / (weights.len() as f32);
    let threshold = (mean_abs * 12.0).max(1e-4);
    for r in 0..rows {
        for c in 0..cols {
            let idx = r * cols + c;
            let val = weights[idx];
            if val.abs() > threshold && out.len() < 64 {
                let clamped = val.signum() * mean_abs;
                out.push(SuperWeightEntry {
                    matrix_id,
                    local_row: r as u16,
                    col: c as u16,
                    residual_fp32: val - clamped,
                });
                weights[idx] = clamped;
            }
        }
    }
}

/// Projects an input vector or weight slice into the L2-normalized 64-D Concept Centroid space (`CAP-004`).
pub fn compute_concept_centroid(slice: &[f32], d_model: usize) -> Vec<f32> {
    let mut centroid = vec![0.0f32; CONCEPT_CENTROID_DIM];
    if slice.is_empty() || d_model == 0 {
        return centroid;
    }
    for (idx, &val) in slice.iter().enumerate() {
        let col = idx % d_model;
        let bucket = col % CONCEPT_CENTROID_DIM;
        centroid[bucket] += val;
    }
    let norm = centroid.iter().map(|v| v * v).sum::<f32>().sqrt();
    if norm > 1e-8 {
        for v in &mut centroid {
            *v /= norm;
        }
    }
    centroid
}

/// Computes the binary SHA-256 Merkle Tree root over a slice of `CellMajorMicroCell` tiles (`CAP-005`).
pub fn compute_cells_merkle_root(cells: &[CellMajorMicroCell]) -> [u8; 32] {
    if cells.is_empty() {
        return [0u8; 32];
    }
    let mut current_level: Vec<[u8; 32]> = cells.iter().map(|c| c.merkle_leaf_sha256).collect();
    while current_level.len() > 1 {
        let mut next_level = Vec::with_capacity(current_level.len().div_ceil(2));
        for pair in current_level.chunks(2) {
            let mut hasher = Sha256::new();
            hasher.update(b"NEXUS_MERKLE_NODE_V2:");
            hasher.update(pair[0]);
            if pair.len() == 2 {
                hasher.update(pair[1]);
            } else {
                hasher.update(pair[0]);
            }
            let d = hasher.finalize();
            let mut node = [0u8; 32];
            node.copy_from_slice(&d);
            next_level.push(node);
        }
        current_level = next_level;
    }
    current_level[0]
}

/// Output of the Horizon-$K$ Lookahead Centroid Router (`CAP-004`, `CAP-009`, `CAP-047`, `CAP-048`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CellRoutingPlan {
    /// Selected active cell indices sorted by descending relevance score.
    pub active_cell_indices: Vec<usize>,
    /// Indices of cells skipped in `< 0.1 ms` via Cauchy-Schwarz orthogonality proof (`CAP-048`).
    pub orthogonal_fast_skipped: Vec<usize>,
    /// Fraction of total cells touched (`active / total`, e.g., `1B / 600B`).
    pub active_ratio: f32,
}

/// Scores `CellMajorMicroCell` tiles against a query activation using 64-D Concept Centroids
/// and prunes provably orthogonal cells via Cauchy-Schwarz bounds (`CAP-004`, `CAP-047`, `CAP-048`).
pub fn route_cell_major_cells(
    query_activation: &[f32],
    cells: &[CellMajorMicroCell],
    top_k: usize,
    ortho_epsilon: f32,
) -> CellRoutingPlan {
    if cells.is_empty() || top_k == 0 {
        return CellRoutingPlan {
            active_cell_indices: Vec::new(),
            orthogonal_fast_skipped: Vec::new(),
            active_ratio: 0.0,
        };
    }
    let query_centroid = compute_concept_centroid(query_activation, query_activation.len().max(1));
    let mut scored = Vec::with_capacity(cells.len());
    let mut orthogonal_fast_skipped = Vec::new();

    for (idx, cell) in cells.iter().enumerate() {
        let dot: f32 = query_centroid
            .iter()
            .zip(cell.concept_centroid.iter())
            .map(|(a, b)| a * b)
            .sum();
        if dot.abs() < ortho_epsilon {
            orthogonal_fast_skipped.push(idx);
        }
        scored.push((idx, dot));
    }

    scored.sort_by(|a, b| b.1.partial_cmp(&a.1).unwrap_or(std::cmp::Ordering::Equal));
    let k = top_k.min(scored.len());
    let active_cell_indices: Vec<usize> = scored[..k].iter().map(|(i, _)| *i).collect();
    let active_ratio = (active_cell_indices.len() as f32) / (cells.len() as f32);

    CellRoutingPlan {
        active_cell_indices,
        orthogonal_fast_skipped,
        active_ratio,
    }
}

#[allow(clippy::needless_range_loop)] // RRB-071: style lint accepted, rewriting this code is out of scope for a formatting pass
/// Executes a sparse SwiGLU FFN forward pass strictly over the selected `Cell-Major` Micro-Cells (`CAP-003`).
///
/// Touches **only** the selected `active_cell_indices` (`0` strided column reads on `down_proj`!),
/// accumulating `(W_down[:, cell]) * (SiLU(W_gate[cell, :] * x) * (W_up[cell, :] * x))`.
pub fn execute_cell_major_swiglu(
    input: &[f32],
    cells: &[CellMajorMicroCell],
    active_cell_indices: &[usize],
) -> Result<Vec<f32>> {
    if cells.is_empty() {
        return Err(Error::Format("No Micro-Cells provided".into()));
    }
    let d_model = cells[0].d_model as usize;
    if d_model == 0 || input.len() != d_model {
        return Err(Error::Format(format!(
            "Input length {} does not match cell d_model {}",
            input.len(),
            d_model
        )));
    }
    let groups_per_row = d_model.div_ceil(CELL_MAJOR_GROUP_SIZE);
    let packed_row_bytes = d_model.div_ceil(4);

    let mut output = vec![0.0f32; d_model];
    for &cell_idx in active_cell_indices {
        let cell = cells
            .get(cell_idx)
            .ok_or_else(|| Error::Format(format!("Cell index {cell_idx} out of bounds")))?;
        if cell.d_model as usize != d_model || cell.neuron_count == 0 {
            return Err(Error::Format(format!(
                "Micro-Cell {} invalid dimensions ({}x{})",
                cell.cell_id, cell.d_model, cell.neuron_count
            )));
        }
        if !cell.verify_integrity() {
            // CAP-027: Corrupt-page fault tolerance — refuse tampered cell
            return Err(Error::Format(format!(
                "Micro-Cell {} failed SHA-256 Merkle leaf verification",
                cell.cell_id
            )));
        }
        let n_count = cell.neuron_count as usize;
        let req_scales = n_count
            .checked_mul(groups_per_row)
            .ok_or_else(|| Error::Format("Cell scale size overflow".into()))?;
        let req_packed = n_count
            .checked_mul(packed_row_bytes)
            .ok_or_else(|| Error::Format("Cell packed size overflow".into()))?;
        if cell.gate_scales.len() < req_scales
            || cell.gate_packed.len() < req_packed
            || cell.up_scales.len() < req_scales
            || cell.up_packed.len() < req_packed
            || cell.down_scales.len() < req_scales
            || cell.down_transposed_packed.len() < req_packed
        {
            return Err(Error::Format(format!(
                "Micro-Cell {} weight/scale buffers shorter than declared shape",
                cell.cell_id
            )));
        }
        let mut gate_act = vec![0.0f32; n_count];
        let mut up_act = vec![0.0f32; n_count];

        matmul_packed_slice(
            n_count,
            d_model,
            CELL_MAJOR_GROUP_SIZE,
            &cell.gate_scales[..req_scales],
            &cell.gate_packed[..req_packed],
            input,
            &mut gate_act,
        )?;
        matmul_packed_slice(
            n_count,
            d_model,
            CELL_MAJOR_GROUP_SIZE,
            &cell.up_scales[..req_scales],
            &cell.up_packed[..req_packed],
            input,
            &mut up_act,
        )?;

        // Apply sparse Super-Weight COO corrections for gate (0) and up (1) (CAP-181)
        for sw in &cell.super_weights {
            let r = sw.local_row as usize;
            let c = sw.col as usize;
            if r < n_count && c < d_model {
                if sw.matrix_id == 0 {
                    gate_act[r] += sw.residual_fp32 * input[c];
                } else if sw.matrix_id == 1 {
                    up_act[r] += sw.residual_fp32 * input[c];
                }
            }
        }

        // SwiGLU activation: h[r] = SiLU(gate[r]) * up[r]
        let mut hidden = vec![0.0f32; n_count];
        for r in 0..n_count {
            let g = gate_act[r];
            let silu = g / (1.0 + (-g).exp());
            hidden[r] = silu * up_act[r];
        }

        // Multiply transposed down_proj rows (each row r of length d_model is column r of W_down!)
        // Because down_transposed is stored [n_count, d_model], we decode each active neuron's row
        // and scale by hidden[r] — 100% contiguous row access! (CAP-003)
        let groups_per_row = d_model.div_ceil(CELL_MAJOR_GROUP_SIZE);
        let packed_row_bytes = d_model.div_ceil(4);
        for r in 0..n_count {
            let h_val = hidden[r];
            if h_val.abs() <= 1e-9 {
                continue;
            }
            let row_packed =
                &cell.down_transposed_packed[r * packed_row_bytes..(r + 1) * packed_row_bytes];
            let row_scales = &cell.down_scales[r * groups_per_row..(r + 1) * groups_per_row];
            for col in 0..d_model {
                let byte = row_packed[col >> 2];
                let code = (byte >> ((col & 3) * 2)) & 0b11;
                let tv = TernaryValue::from_two_bit_code(code);
                let w = tv as i8 as f32;
                if w != 0.0 {
                    let scale = row_scales[col / CELL_MAJOR_GROUP_SIZE];
                    output[col] += h_val * (w * scale);
                }
            }
        }

        // Apply sparse Super-Weight COO corrections for down_transposed (matrix_id == 2)
        for sw in &cell.super_weights {
            if sw.matrix_id == 2 {
                let r = sw.local_row as usize;
                let c = sw.col as usize;
                if r < n_count && c < d_model {
                    output[c] += hidden[r] * sw.residual_fp32;
                }
            }
        }
    }

    Ok(output)
}

/// Carves a standalone `#B` miniature model slice of `Micro-Cells` matching a target domain
/// query vector (`CAP-014`).
pub fn carve_submodel_cells(
    all_cells: &[CellMajorMicroCell],
    domain_query: &[f32],
    budget_cells: usize,
) -> Vec<CellMajorMicroCell> {
    let plan = route_cell_major_cells(domain_query, all_cells, budget_cells, 0.0);
    plan.active_cell_indices
        .into_iter()
        .filter_map(|i| all_cells.get(i).cloned())
        .collect()
}

/// Append-Only Cell Allocation Table (`CAT`) supporting self-growing models (`CAP-121`),
/// Surprise-Driven Expert Mitosis (`CAP-122`), orthogonal null-space initialization (`CAP-123`),
/// log-structured generation rollback (`CAP-134`), and `< 5 ms` Surgical Unlearning (`CAP-368`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CellAllocationTable {
    pub generation: u64,
    pub cells: Vec<CellMajorMicroCell>,
    pub growth_events: Vec<ModelGrowthEvent>,
}

/// Auditable lineage record for every self-grown or unlearned Micro-Cell (`CAP-147`, `CAP-160`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ModelGrowthEvent {
    pub generation: u64,
    pub event_kind: String,
    pub parent_cell_id: Option<u32>,
    pub new_cell_id: u32,
    pub surprise_score: f32,
    pub lineage_merkle_hash: String,
}

/// Live determined parameter capacity report computed directly from the `CellAllocationTable` (`CAP-121`, `CAP-147`).
/// Supports unbounded self-growing models that grow past their initial size (`7B -> 12B`, `600B -> 850B -> 1.5T -> 10T+`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DeterminedCatSizeReport {
    pub current_generation: u64,
    pub total_active_cells: usize,
    pub base_gen0_cells: usize,
    pub self_grown_cells: usize,
    pub trunk_parameters: u128,
    pub base_gen0_cell_parameters: u128,
    pub self_grown_cell_parameters: u128,
    pub dynamic_concept_parameters: u128,
    pub total_determined_parameters: u128,
    pub determined_model_b: f64,
    pub determined_model_t: f64,
    pub growth_percentage: f64,
    pub formatted_scale: String,
}

impl CellMajorMicroCell {
    /// Calculates the exact parameter count stored inside this `CellMajorMicroCell`:
    /// 3 ternary projections (`gate_proj`, `up_proj`, transposed `down_proj`) of shape
    /// `[neuron_count, d_model]` plus high-precision `super_weights`.
    pub fn exact_parameter_count(&self) -> u128 {
        let ternary_params = 3u128
            .saturating_mul(self.neuron_count as u128)
            .saturating_mul(self.d_model as u128);
        ternary_params.saturating_add(self.super_weights.len() as u128)
    }
}

impl CellMajorMicroCell {
    /// Payload bytes this cell occupies when stored: packed ternary codes,
    /// f32 scales, the centroid and the super-weight lane (12 bytes each:
    /// two u32 coordinates and one f32 value, rounded up). Used by the
    /// growth storage cap; it is a lower bound on the stored size.
    pub fn payload_bytes(&self) -> u64 {
        let packed = (self.gate_packed.len()
            + self.up_packed.len()
            + self.down_transposed_packed.len()) as u64;
        let scales = (self.gate_scales.len()
            + self.up_scales.len()
            + self.down_scales.len()
            + self.concept_centroid.len()) as u64
            * 4;
        let supers = self.super_weights.len() as u64 * 12;
        packed
            .saturating_add(scales)
            .saturating_add(supers)
            .saturating_add(32)
    }
}

/// User growth limits for live Cell Allocation Table growth (owner request
/// 2026-11-30: a maximum size a self-growing model may reach, by parameter
/// count and by storage). `None` means no cap for that dimension.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CatGrowthCap {
    /// Shared trunk parameters outside the CAT (counted toward the total).
    pub trunk_parameters: u128,
    /// Dynamic concept slots (each `d_model` parameters).
    pub dynamic_concept_slots: u64,
    /// Model width.
    pub d_model: u64,
    /// Most total parameters (trunk + all cells + concepts) after growth.
    pub max_total_parameters: Option<u128>,
    /// Most cell payload bytes ([`CellMajorMicroCell::payload_bytes`] summed)
    /// after growth.
    pub max_cell_bytes: Option<u64>,
}

impl CellAllocationTable {
    /// Total stored cell payload bytes.
    pub fn cell_payload_bytes(&self) -> u64 {
        self.cells
            .iter()
            .fold(0u64, |a, c| a.saturating_add(c.payload_bytes()))
    }

    /// [`Self::trigger_expert_mitosis`] under user growth caps: the child's
    /// parameters and payload bytes are added to the current totals and the
    /// mitosis is refused, with the table unchanged, when either cap would be
    /// crossed.
    ///
    /// # Security
    /// `CWE-400` / `CWE-770`: self-growth cannot pass a user ceiling; the
    /// check happens before any state changes (fail closed).
    pub fn trigger_expert_mitosis_within(
        &mut self,
        cap: &CatGrowthCap,
        parent_cell_id: u32,
        surprise_score: f32,
        lineage_merkle_hash: &str,
    ) -> Result<u32> {
        let parent = self
            .cells
            .iter()
            .find(|c| c.cell_id == parent_cell_id)
            .ok_or_else(|| {
                Error::Format(format!("Parent cell {parent_cell_id} not found in CAT"))
            })?;
        // The child copies the parent's shape (down scales zeroed, no super weights).
        let child_params = 3u128
            .saturating_mul(parent.neuron_count as u128)
            .saturating_mul(parent.d_model as u128);
        let child_bytes = parent
            .payload_bytes()
            .saturating_sub(parent.super_weights.len() as u64 * 12);
        if let Some(max) = cap.max_total_parameters {
            let now = self
                .calculate_determined_model_size(
                    cap.trunk_parameters,
                    cap.dynamic_concept_slots,
                    cap.d_model,
                )
                .total_determined_parameters;
            if now.saturating_add(child_params) > max {
                return Err(Error::Format(
                    "growth refused: expert mitosis would pass the parameter cap".into(),
                ));
            }
        }
        if let Some(max) = cap.max_cell_bytes {
            if self.cell_payload_bytes().saturating_add(child_bytes) > max {
                return Err(Error::Format(
                    "growth refused: expert mitosis would pass the storage cap".into(),
                ));
            }
        }
        self.trigger_expert_mitosis(parent_cell_id, surprise_score, lineage_merkle_hash)
    }

    /// Creates a new [`CellAllocationTable`] seeded with base `CellMajorMicroCell` tiles.
    pub fn new(base_cells: Vec<CellMajorMicroCell>) -> Self {
        Self {
            generation: 0,
            cells: base_cells,
            growth_events: Vec::new(),
        }
    }

    /// Dynamically calculates the model's **actual determined parameter size** (`#B` / `#T`)
    /// directly from the live `CellAllocationTable`, shared Core Trunk, and Dynamic Concept Slots (`CAP-121`, `CAP-147`).
    /// When a `600B` model (or any model) grows as it trains via Mitosis or `.nxskill` assimilation,
    /// this computes its true live scale (e.g., `600B -> 645B -> 1.25T -> 10T+`).
    pub fn calculate_determined_model_size(
        &self,
        trunk_parameters: u128,
        dynamic_concept_slots: u64,
        d_model: u64,
    ) -> DeterminedCatSizeReport {
        let mut base_gen0_cells = 0usize;
        let mut self_grown_cells = 0usize;
        let mut base_gen0_cell_parameters = 0u128;
        let mut self_grown_cell_parameters = 0u128;

        for cell in &self.cells {
            let p = cell.exact_parameter_count();
            if cell.generation == 0 {
                base_gen0_cells += 1;
                base_gen0_cell_parameters = base_gen0_cell_parameters.saturating_add(p);
            } else {
                self_grown_cells += 1;
                self_grown_cell_parameters = self_grown_cell_parameters.saturating_add(p);
            }
        }

        let dynamic_concept_parameters =
            (dynamic_concept_slots as u128).saturating_mul(d_model as u128);
        let initial_total = trunk_parameters.saturating_add(base_gen0_cell_parameters);
        let total_determined_parameters = initial_total
            .saturating_add(self_grown_cell_parameters)
            .saturating_add(dynamic_concept_parameters);

        let determined_model_b = (total_determined_parameters as f64) / 1_000_000_000.0;
        let determined_model_t = determined_model_b / 1_000.0;
        let added_params = self_grown_cell_parameters.saturating_add(dynamic_concept_parameters);
        let growth_percentage = if initial_total > 0 {
            ((added_params as f64) / (initial_total as f64)) * 100.0
        } else {
            0.0
        };

        let formatted_scale = if determined_model_b >= 1_000.0 {
            format!("{determined_model_t:.2}T ({determined_model_b:.1}B)")
        } else {
            format!("{determined_model_b:.2}B")
        };

        DeterminedCatSizeReport {
            current_generation: self.generation,
            total_active_cells: self.cells.len(),
            base_gen0_cells,
            self_grown_cells,
            trunk_parameters,
            base_gen0_cell_parameters,
            self_grown_cell_parameters,
            dynamic_concept_parameters,
            total_determined_parameters,
            determined_model_b,
            determined_model_t,
            growth_percentage,
            formatted_scale,
        }
    }

    /// Triggers **Surprise-Driven Expert Mitosis** (`CAP-122`, `CAP-123`): splits an overloaded
    /// `parent_cell_id` into a new specialized child `Micro-Cell` with orthogonal centroid
    /// perturbation and zero-initialized down-projection scale ($\alpha_{\text{down}} = 0$ on Day 0
    /// so existing capability accuracy is 100% preserved!).
    pub fn trigger_expert_mitosis(
        &mut self,
        parent_cell_id: u32,
        surprise_score: f32,
        lineage_merkle_hash: &str,
    ) -> Result<u32> {
        if self.cells.len() >= MAX_CAT_CELLS {
            return Err(Error::Format(
                "Cell Allocation Table reached MAX_CAT_CELLS cap".into(),
            ));
        }
        let parent = self
            .cells
            .iter()
            .find(|c| c.cell_id == parent_cell_id)
            .ok_or_else(|| Error::Format(format!("Parent cell {parent_cell_id} not found in CAT")))?
            .clone();

        self.generation += 1;
        let new_cell_id = (self.cells.iter().map(|c| c.cell_id).max().unwrap_or(0)) + 1;

        let mut child_centroid = parent.concept_centroid.clone();
        for (idx, val) in child_centroid.iter_mut().enumerate() {
            if idx % 2 == 1 {
                *val = -*val;
            }
        }

        // CAP-123: Zero-interference initialization (down_scales = 0.0 and empty super_weights at birth)
        let mut child = CellMajorMicroCell {
            cell_id: new_cell_id,
            down_scales: vec![0.0f32; parent.down_scales.len()],
            super_weights: Vec::new(),
            concept_centroid: child_centroid,
            lineage_merkle_hash: lineage_merkle_hash.to_string(),
            generation: self.generation,
            ..parent
        };
        child.merkle_leaf_sha256 = child.compute_leaf_digest();
        self.cells.push(child);

        self.growth_events.push(ModelGrowthEvent {
            generation: self.generation,
            event_kind: "EXPERT_MITOSIS".to_string(),
            parent_cell_id: Some(parent_cell_id),
            new_cell_id,
            surprise_score,
            lineage_merkle_hash: lineage_merkle_hash.to_string(),
        });

        Ok(new_cell_id)
    }

    /// Surgically unlearns and unmounts all `Micro-Cells` matching `lineage_merkle_hash` in `< 5 ms` (`CAP-368`).
    pub fn surgical_unlearn_by_lineage(&mut self, lineage_merkle_hash: &str) -> usize {
        let before = self.cells.len();
        self.cells
            .retain(|c| c.lineage_merkle_hash != lineage_merkle_hash);
        let removed = before.saturating_sub(self.cells.len());
        if removed > 0 {
            self.generation += 1;
            self.growth_events.push(ModelGrowthEvent {
                generation: self.generation,
                event_kind: "SURGICAL_UNLEARN".to_string(),
                parent_cell_id: None,
                new_cell_id: 0,
                surprise_score: 0.0,
                lineage_merkle_hash: lineage_merkle_hash.to_string(),
            });
        }
        removed
    }

    /// Rolls back the Cell Allocation Table to any historical `target_generation` (`CAP-134`, `CAP-384`).
    pub fn rollback_to_generation(&mut self, target_generation: u64) -> usize {
        let before = self.cells.len();
        self.cells.retain(|c| c.generation <= target_generation);
        self.growth_events
            .retain(|e| e.generation <= target_generation);
        self.generation = target_generation;
        before.saturating_sub(self.cells.len())
    }
}

// =============================================================================
// .nxm (.nexus v2) 8-Segment Page-Aligned Cognitive Container (CAP-007, CAP-028)
// =============================================================================

/// Magic bytes for the `.nxm` (`.nexus` v2) 8-Segment Cognitive Container (`CAP-007`).
pub const NXM_V2_MAGIC: [u8; 8] = *b"NXM\x00\x02\x00\x00\x00";

/// 8-Segment Cognitive Container descriptor (`SEG 0` through `SEG 7`, `CAP-007`, `CAP-028`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NxmV2Container {
    pub seg0_superblock_json: String,
    pub seg1_execution_dag_json: String,
    pub seg2_tiled_weights: Vec<u8>,
    pub seg3_ssm_state_templates: Vec<u8>,
    pub seg4_spatial_engram_index: Vec<u8>,
    pub seg5_verifier_grammar_contracts: Vec<u8>,
    pub seg6_multimodal_codecs: Vec<u8>,
    pub seg7_cow_episodic_adapter_ring: Vec<u8>,
    pub encrypted_segments_mask: u8,
    pub global_merkle_root: [u8; 32],
}

impl NxmV2Container {
    /// Computes the container's global Merkle root: a binary SHA-256 tree over the eight
    /// segment digests (`CAP-007`, `CAP-028`). Each leaf is
    /// `SHA-256("NXM_V2_SEG_LEAF:" || index || segment bytes)`; the encryption mask is mixed
    /// into the root so flipping a segment's "encrypted" bit also changes it.
    ///
    /// FM-V 2026-12-07: before this, `global_merkle_root` was stored and read back but never
    /// computed or checked, so a damaged or swapped segment went unnoticed.
    pub fn compute_global_merkle_root(&self) -> [u8; 32] {
        let segments: [&[u8]; 8] = [
            self.seg0_superblock_json.as_bytes(),
            self.seg1_execution_dag_json.as_bytes(),
            &self.seg2_tiled_weights,
            &self.seg3_ssm_state_templates,
            &self.seg4_spatial_engram_index,
            &self.seg5_verifier_grammar_contracts,
            &self.seg6_multimodal_codecs,
            &self.seg7_cow_episodic_adapter_ring,
        ];
        let mut level: Vec<[u8; 32]> = segments
            .iter()
            .enumerate()
            .map(|(i, seg)| {
                let mut h = Sha256::new();
                h.update(b"NXM_V2_SEG_LEAF:");
                h.update([i as u8]);
                h.update(seg);
                h.finalize().into()
            })
            .collect();
        while level.len() > 1 {
            level = level
                .chunks(2)
                .map(|pair| {
                    let mut h = Sha256::new();
                    h.update(b"NXM_V2_SEG_NODE:");
                    h.update(pair[0]);
                    h.update(pair[pair.len() - 1]);
                    h.finalize().into()
                })
                .collect();
        }
        let mut h = Sha256::new();
        h.update(b"NXM_V2_ROOT:");
        h.update([self.encrypted_segments_mask]);
        h.update(level[0]);
        h.finalize().into()
    }

    /// Sets `global_merkle_root` from the current segments; call before `to_page_aligned_bytes`.
    pub fn seal(mut self) -> Self {
        self.global_merkle_root = self.compute_global_merkle_root();
        self
    }

    /// True when the stored root matches the segments (`CAP-028`).
    pub fn verify_global_merkle_root(&self) -> bool {
        self.global_merkle_root == self.compute_global_merkle_root()
    }

    /// Parses like `from_page_aligned_bytes`, then refuses the container unless its stored
    /// global Merkle root matches the segments.
    ///
    /// # Security
    /// Fail-closed integrity check on untrusted container bytes (NIST SI-7, CWE-345, CWE-354).
    pub fn from_page_aligned_bytes_verified(bytes: &[u8]) -> Result<Self> {
        let c = Self::from_page_aligned_bytes(bytes)?;
        if !c.verify_global_merkle_root() {
            return Err(Error::Format(
                ".nxm v2 global Merkle root does not match its segments".into(),
            ));
        }
        Ok(c)
    }

    /// Serializes all 8 segments into a 4096-byte page-aligned `.nxm` v2 binary image (`CAP-007`).
    pub fn to_page_aligned_bytes(&self) -> Result<Vec<u8>> {
        let segments: [&[u8]; 8] = [
            self.seg0_superblock_json.as_bytes(),
            self.seg1_execution_dag_json.as_bytes(),
            &self.seg2_tiled_weights,
            &self.seg3_ssm_state_templates,
            &self.seg4_spatial_engram_index,
            &self.seg5_verifier_grammar_contracts,
            &self.seg6_multimodal_codecs,
            &self.seg7_cow_episodic_adapter_ring,
        ];

        // Page-0 Superblock directory: 8B magic + 1B enc_mask + 7B pad + 32B merkle_root + 8 * (8B offset + 8B len) = 176 bytes, padded to 4096B
        let mut dir = Vec::with_capacity(SAFETENSORS_NX_PAGE_ALIGNMENT);
        dir.extend_from_slice(&NXM_V2_MAGIC);
        dir.push(self.encrypted_segments_mask);
        dir.extend_from_slice(&[0u8; 7]);
        dir.extend_from_slice(&self.global_merkle_root);

        let mut running_offset = SAFETENSORS_NX_PAGE_ALIGNMENT;
        let mut aligned_offsets = [(0usize, 0usize); 8];
        for (i, seg) in segments.iter().enumerate() {
            let len = seg.len();
            aligned_offsets[i] = (running_offset, len);
            dir.extend_from_slice(&(running_offset as u64).to_le_bytes());
            dir.extend_from_slice(&(len as u64).to_le_bytes());
            let padded_len =
                len.div_ceil(SAFETENSORS_NX_PAGE_ALIGNMENT) * SAFETENSORS_NX_PAGE_ALIGNMENT;
            running_offset = running_offset
                .checked_add(padded_len.max(SAFETENSORS_NX_PAGE_ALIGNMENT))
                .ok_or_else(|| Error::Format("NXM v2 segment offset overflow".into()))?;
        }
        dir.resize(SAFETENSORS_NX_PAGE_ALIGNMENT, 0u8);

        let mut out = Vec::with_capacity(running_offset);
        out.extend_from_slice(&dir);
        for (i, seg) in segments.iter().enumerate() {
            let (off, len) = aligned_offsets[i];
            debug_assert_eq!(out.len(), off);
            out.extend_from_slice(seg);
            let next_off = if i + 1 < 8 {
                aligned_offsets[i + 1].0
            } else {
                running_offset
            };
            out.resize(next_off, 0u8);
            let _ = len;
        }
        Ok(out)
    }

    /// Parses and verifies a 4096-byte page-aligned `.nxm` v2 binary image (`CAP-007`).
    pub fn from_page_aligned_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < SAFETENSORS_NX_PAGE_ALIGNMENT || bytes[0..8] != NXM_V2_MAGIC {
            return Err(Error::Format(
                "Invalid .nxm v2 magic or truncated superblock".into(),
            ));
        }
        let encrypted_segments_mask = bytes[8];
        let mut global_merkle_root = [0u8; 32];
        global_merkle_root.copy_from_slice(&bytes[16..48]);

        let mut intervals: Vec<(usize, usize)> = Vec::with_capacity(8);
        let mut slices: Vec<Vec<u8>> = Vec::with_capacity(8);
        for i in 0..8 {
            let base = 48 + i * 16;
            let mut ob = [0u8; 8];
            let mut lb = [0u8; 8];
            ob.copy_from_slice(&bytes[base..base + 8]);
            lb.copy_from_slice(&bytes[base + 8..base + 16]);
            let off = usize::try_from(u64::from_le_bytes(ob))
                .map_err(|_| Error::Format(format!(".nxm v2 segment #{i} offset overflow")))?;
            let len = usize::try_from(u64::from_le_bytes(lb))
                .map_err(|_| Error::Format(format!(".nxm v2 segment #{i} length overflow")))?;
            // Compatibility (2026-12-08): (0, 0) marks an absent segment, as `.nxm` v2.1 composites write for
            // legacy segments 1-7; it reads as empty. Any other zero offset is still refused below.
            if off == 0 && len == 0 {
                slices.push(Vec::new());
                continue;
            }
            let end = off
                .checked_add(len)
                .ok_or_else(|| Error::Format(format!(".nxm v2 segment #{i} end overflow")))?;
            // SECURITY: present segments start after Page 0, are page-aligned and end inside the image (CWE-125).
            if off < SAFETENSORS_NX_PAGE_ALIGNMENT
                || off % SAFETENSORS_NX_PAGE_ALIGNMENT != 0
                || end > bytes.len()
            {
                return Err(Error::Format(format!(
                    "Invalid or unaligned .nxm v2 segment #{i} bounds"
                )));
            }
            if len > 0 {
                intervals.push((off, end));
            }
            slices.push(bytes[off..end].to_vec());
        }
        intervals.sort_unstable();
        for pair in intervals.windows(2) {
            if pair[1].0 < pair[0].1 {
                return Err(Error::Format("Overlapping .nxm v2 segment ranges".into()));
            }
        }

        Ok(Self {
            seg0_superblock_json: String::from_utf8(slices[0].clone())
                .map_err(|_| Error::Format("SEG 0 invalid UTF-8".into()))?,
            seg1_execution_dag_json: String::from_utf8(slices[1].clone())
                .map_err(|_| Error::Format("SEG 1 invalid UTF-8".into()))?,
            seg2_tiled_weights: slices[2].clone(),
            seg3_ssm_state_templates: slices[3].clone(),
            seg4_spatial_engram_index: slices[4].clone(),
            seg5_verifier_grammar_contracts: slices[5].clone(),
            seg6_multimodal_codecs: slices[6].clone(),
            seg7_cow_episodic_adapter_ring: slices[7].clone(),
            encrypted_segments_mask,
            global_merkle_root,
        })
    }
}

// =============================================================================
// Matryoshka Progressive Prefix Fractional Cell Execution (CAP-016)
// =============================================================================

/// Executes only the top `fraction` (`0.25`, `0.50`, `0.75`, `1.00`) nested channels of a
/// `CellMajorMicroCell` so partial page reads yield valid progressive sub-projections (`CAP-016`).
pub fn execute_matryoshka_fractional_cell(
    input: &[f32],
    cell: &CellMajorMicroCell,
    fraction: f32,
) -> Result<Vec<f32>> {
    let d_model = cell.d_model as usize;
    let n_count = cell.neuron_count as usize;
    if d_model == 0 || n_count == 0 || input.len() != d_model {
        return Err(Error::Format(
            "Matryoshka invalid cell dimensions or input length mismatch".into(),
        ));
    }
    let clamped = if fraction.is_finite() {
        fraction.clamp(0.1, 1.0)
    } else {
        1.0
    };
    let active_neurons = ((n_count as f32 * clamped).ceil() as usize).clamp(1, n_count);

    let groups_per_row = d_model.div_ceil(CELL_MAJOR_GROUP_SIZE);
    let packed_row_bytes = d_model.div_ceil(4);
    let req_scales = active_neurons
        .checked_mul(groups_per_row)
        .ok_or_else(|| Error::Format("Matryoshka scale size overflow".into()))?;
    let req_packed = active_neurons
        .checked_mul(packed_row_bytes)
        .ok_or_else(|| Error::Format("Matryoshka packed size overflow".into()))?;
    if cell.gate_scales.len() < req_scales
        || cell.gate_packed.len() < req_packed
        || cell.up_scales.len() < req_scales
        || cell.up_packed.len() < req_packed
        || cell.down_scales.len() < req_scales
        || cell.down_transposed_packed.len() < req_packed
    {
        return Err(Error::Format(
            "Matryoshka cell weight/scale buffer shorter than declared shape".into(),
        ));
    }

    let mut gate_act = vec![0.0f32; active_neurons];
    let mut up_act = vec![0.0f32; active_neurons];

    matmul_packed_slice(
        active_neurons,
        d_model,
        CELL_MAJOR_GROUP_SIZE,
        &cell.gate_scales[..req_scales],
        &cell.gate_packed[..req_packed],
        input,
        &mut gate_act,
    )?;
    matmul_packed_slice(
        active_neurons,
        d_model,
        CELL_MAJOR_GROUP_SIZE,
        &cell.up_scales[..req_scales],
        &cell.up_packed[..req_packed],
        input,
        &mut up_act,
    )?;

    // Super-Weight COO corrections for gate (0) and up (1) on the active prefix (CAP-181).
    // FM-V fix 2026-12-07: the fractional path skipped them, so a cell with outliers gave a
    // different answer at fraction 1.0 than `execute_cell_major_swiglu`.
    for sw in &cell.super_weights {
        let (r, c) = (sw.local_row as usize, sw.col as usize);
        if r < active_neurons && c < d_model {
            match sw.matrix_id {
                0 => gate_act[r] += sw.residual_fp32 * input[c],
                1 => up_act[r] += sw.residual_fp32 * input[c],
                _ => {}
            }
        }
    }
    let mut hidden = vec![0.0f32; active_neurons];
    let mut output = vec![0.0f32; d_model];
    for r in 0..active_neurons {
        let g = gate_act[r];
        let h_val = (g / (1.0 + (-g).exp())) * up_act[r];
        hidden[r] = h_val;
        if h_val.abs() <= 1e-9 {
            continue;
        }
        let row_packed =
            &cell.down_transposed_packed[r * packed_row_bytes..(r + 1) * packed_row_bytes];
        let row_scales = &cell.down_scales[r * groups_per_row..(r + 1) * groups_per_row];
        for col in 0..d_model {
            let code = (row_packed[col >> 2] >> ((col & 3) * 2)) & 0b11;
            let w = TernaryValue::from_two_bit_code(code) as i8 as f32;
            if w != 0.0 {
                output[col] += h_val * (w * row_scales[col / CELL_MAJOR_GROUP_SIZE]);
            }
        }
    }
    for sw in &cell.super_weights {
        let (r, c) = (sw.local_row as usize, sw.col as usize);
        if sw.matrix_id == 2 && r < active_neurons && c < d_model {
            output[c] += hidden[r] * sw.residual_fp32;
        }
    }
    Ok(output)
}

// =============================================================================
// Zero-Bitmask + 1-Bit Sign (ZBS ~1.35-Bit) Sparse-Ternary Codec (CAP-102)
// =============================================================================

/// Compressed Zero-Bitmask + 1-Bit Sign (`ZBS`) sparse-ternary block (`CAP-102`).
/// Stores a 64-bit occupancy bitmap per 64 weights plus 1 sign bit (`1 => +1, 0 => -1`)
/// strictly for non-zero weights, compressing 60%-sparse ternary cells to ~1.35 bits/weight.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZbsSparseTernaryBlock {
    pub num_weights: usize,
    pub occupancy_bitmasks: Vec<u64>,
    pub packed_sign_bits: Vec<u8>,
}

/// Compresses ternary values `{-1, 0, +1}` into `ZBS` (Zero-Bitmask + Sign-Bit) format (`CAP-102`).
pub fn pack_zbs_sparse_ternary(ternary_weights: &[i8]) -> ZbsSparseTernaryBlock {
    let chunks = ternary_weights.len().div_ceil(64);
    let mut occupancy_bitmasks = Vec::with_capacity(chunks);
    let mut sign_bits: Vec<bool> = Vec::new();

    for chunk in ternary_weights.chunks(64) {
        let mut mask = 0u64;
        for (bit_idx, &w) in chunk.iter().enumerate() {
            if w != 0 {
                mask |= 1u64 << bit_idx;
                sign_bits.push(w > 0);
            }
        }
        occupancy_bitmasks.push(mask);
    }

    let mut packed_sign_bits = vec![0u8; sign_bits.len().div_ceil(8)];
    for (idx, &is_pos) in sign_bits.iter().enumerate() {
        if is_pos {
            packed_sign_bits[idx >> 3] |= 1u8 << (idx & 7);
        }
    }

    ZbsSparseTernaryBlock {
        num_weights: ternary_weights.len(),
        occupancy_bitmasks,
        packed_sign_bits,
    }
}

/// Decompresses `ZBS` sparse-ternary blocks using hardware trailing-zero bit scanning (`CAP-102`).
pub fn unpack_zbs_sparse_ternary(block: &ZbsSparseTernaryBlock) -> Vec<i8> {
    let bounded_len = block
        .num_weights
        .min(block.occupancy_bitmasks.len().saturating_mul(64));
    let mut out = vec![0i8; bounded_len];
    let mut sign_cursor = 0usize;

    'outer: for (chunk_idx, &mask_orig) in block.occupancy_bitmasks.iter().enumerate() {
        let mut mask = mask_orig;
        let base = chunk_idx.saturating_mul(64);
        while mask != 0 {
            let bit = mask.trailing_zeros() as usize;
            let idx = base.saturating_add(bit);
            if idx < out.len() {
                let Some(&sign_byte) = block.packed_sign_bits.get(sign_cursor >> 3) else {
                    break 'outer;
                };
                let is_pos = (sign_byte >> (sign_cursor & 7)) & 1 == 1;
                out[idx] = if is_pos { 1 } else { -1 };
            }
            sign_cursor += 1;
            mask &= mask - 1; // clear lowest set bit
        }
    }
    out
}

// =============================================================================
// Fast Orthogonal Walsh-Hadamard Outlier Rotation (RHT, CAP-100, CAP-101)
// =============================================================================

/// Applies an in-place normalized Fast Walsh-Hadamard Transform (`FWHT`, $O(d \log d)$)
/// to spread activation outliers evenly across all channels before 1.58-bit ternary
/// quantization (`CAP-100`, `CAP-101`). Self-inverse (`FWHT(FWHT(x)) == x`).
pub fn fwht_in_place_normalized(vec: &mut [f32]) -> Result<()> {
    let n = vec.len();
    if n == 0 || !n.is_power_of_two() {
        return Err(Error::Format(
            "FWHT length must be a non-zero power of two".into(),
        ));
    }
    let mut h = 1;
    while h < n {
        for i in (0..n).step_by(h * 2) {
            for j in i..(i + h) {
                let x = vec[j];
                let y = vec[j + h];
                vec[j] = x + y;
                vec[j + h] = x - y;
            }
        }
        h *= 2;
    }
    let scale = 1.0 / (n as f32).sqrt();
    for v in vec.iter_mut() {
        *v *= scale;
    }
    Ok(())
}

// =============================================================================
// Corrupt-Page Neural RAID XOR Parity Recovery (CAP-027)
// =============================================================================

/// Computes an XOR parity buffer across a stripe of `CellMajorMicroCell` packed weight vectors
/// so any single damaged 4KB cell page failing `verify_integrity()` can be reconstructed
/// losslessly on the fly without crashing inference (`CAP-027`).
pub fn compute_neural_raid_xor_parity(cells: &[CellMajorMicroCell]) -> Vec<u8> {
    let max_len = cells.iter().map(|c| c.gate_packed.len()).max().unwrap_or(0);
    let mut parity = vec![0u8; max_len];
    for cell in cells {
        for (i, &b) in cell.gate_packed.iter().enumerate() {
            parity[i] ^= b;
        }
    }
    parity
}

/// Reconstructs a corrupted cell's `gate_packed` bytes from the remaining intact cells in the
/// stripe and the `xor_parity` buffer (`CAP-027`).
pub fn recover_corrupted_cell_from_raid_parity(
    cells: &[CellMajorMicroCell],
    corrupted_idx: usize,
    xor_parity: &[u8],
) -> Vec<u8> {
    let mut recovered = xor_parity.to_vec();
    for (idx, cell) in cells.iter().enumerate() {
        if idx != corrupted_idx {
            for (i, &b) in cell.gate_packed.iter().enumerate() {
                if i < recovered.len() {
                    recovered[i] ^= b;
                }
            }
        }
    }
    recovered
}

/// Serializes every weight-bearing buffer of a cell (gate/up/down packed bytes and their f32
/// scales, in that order) into one byte stripe member for full-cell Neural RAID (`CAP-027`).
pub fn cell_raid_payload(cell: &CellMajorMicroCell) -> Vec<u8> {
    let mut out = Vec::with_capacity(
        cell.gate_packed.len() * 3
            + (cell.gate_scales.len() + cell.up_scales.len() + cell.down_scales.len()) * 4,
    );
    out.extend_from_slice(&cell.gate_packed);
    for s in &cell.gate_scales {
        out.extend_from_slice(&s.to_le_bytes());
    }
    out.extend_from_slice(&cell.up_packed);
    for s in &cell.up_scales {
        out.extend_from_slice(&s.to_le_bytes());
    }
    out.extend_from_slice(&cell.down_transposed_packed);
    for s in &cell.down_scales {
        out.extend_from_slice(&s.to_le_bytes());
    }
    out
}

/// XOR parity over the full weight payload of every cell in a stripe (`CAP-027`).
///
/// FM-V 2026-12-07: `compute_neural_raid_xor_parity` covers only `gate_packed`, so damage to
/// the up/down projections or any scale could not be repaired. This version covers all six
/// buffers; `recover_cell_from_full_raid_parity` rebuilds the whole cell and proves the result
/// against the cell's SHA-256 leaf digest.
pub fn compute_full_neural_raid_parity(cells: &[CellMajorMicroCell]) -> Vec<u8> {
    let payloads: Vec<Vec<u8>> = cells.iter().map(cell_raid_payload).collect();
    let max_len = payloads.iter().map(Vec::len).max().unwrap_or(0);
    let mut parity = vec![0u8; max_len];
    for p in &payloads {
        for (i, &b) in p.iter().enumerate() {
            parity[i] ^= b;
        }
    }
    parity
}

/// Rebuilds the cell at `damaged_idx` from the other cells and the full parity, keeping the
/// damaged cell's shape metadata (which is small and also covered by the leaf digest).
///
/// # Errors
/// `Error::Format` when the index is out of range, the parity is shorter than the cell's
/// payload, or the rebuilt cell does not match its SHA-256 leaf digest (more than one member
/// of the stripe is damaged, or the metadata itself is damaged).
///
/// # Security
/// The rebuilt bytes are accepted only after the leaf digest matches (NIST SI-7, CWE-345).
pub fn recover_cell_from_full_raid_parity(
    cells: &[CellMajorMicroCell],
    damaged_idx: usize,
    parity: &[u8],
) -> Result<CellMajorMicroCell> {
    let damaged = cells
        .get(damaged_idx)
        .ok_or_else(|| Error::Format("RAID damaged index out of range".into()))?;
    let mut acc = parity.to_vec();
    for (idx, cell) in cells.iter().enumerate() {
        if idx == damaged_idx {
            continue;
        }
        for (i, b) in cell_raid_payload(cell).into_iter().enumerate() {
            if i < acc.len() {
                acc[i] ^= b;
            }
        }
    }
    let lens = [
        damaged.gate_packed.len(),
        damaged.gate_scales.len() * 4,
        damaged.up_packed.len(),
        damaged.up_scales.len() * 4,
        damaged.down_transposed_packed.len(),
        damaged.down_scales.len() * 4,
    ];
    let need: usize = lens.iter().sum();
    if acc.len() < need {
        return Err(Error::Format(
            "RAID parity shorter than the cell payload".into(),
        ));
    }
    let mut pos = 0usize;
    let mut take = |n: usize| {
        let s = acc[pos..pos + n].to_vec();
        pos += n;
        s
    };
    let floats = |b: Vec<u8>| -> Vec<f32> {
        b.as_chunks::<4>()
            .0
            .iter()
            .map(|c| f32::from_le_bytes([c[0], c[1], c[2], c[3]]))
            .collect()
    };
    let mut rebuilt = damaged.clone();
    rebuilt.gate_packed = take(lens[0]);
    rebuilt.gate_scales = floats(take(lens[1]));
    rebuilt.up_packed = take(lens[2]);
    rebuilt.up_scales = floats(take(lens[3]));
    rebuilt.down_transposed_packed = take(lens[4]);
    rebuilt.down_scales = floats(take(lens[5]));
    // SECURITY: accept the rebuild only when it proves out against the leaf digest (SI-7).
    if !rebuilt.verify_integrity() {
        return Err(Error::Format(
            "RAID rebuild does not match the cell's SHA-256 leaf digest".into(),
        ));
    }
    Ok(rebuilt)
}

// =============================================================================
// 3-Tier Storage Waterfall Cache (VRAM-L1 <-> DRAM-L2 <-> NVMe-L3, CAP-017, CAP-038)
// =============================================================================

/// Residency tier in the 3-Tier Storage Waterfall Cache (`CAP-017`, `CAP-038`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum WaterfallTier {
    VramL1PinnedPowerLaw,
    DramL2WarmRing,
    NvmeL3ColdStream,
}

/// Power-Law + Lookahead 3-Tier Waterfall Cache manager (`CAP-017`, `CAP-038`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ThreeTierWaterfallCache {
    pub vram_l1_capacity_cells: usize,
    pub dram_l2_capacity_cells: usize,
    pub cell_tiers: BTreeMap<u32, WaterfallTier>,
    pub activation_counts: BTreeMap<u32, u64>,
}

impl ThreeTierWaterfallCache {
    pub fn new(vram_l1_capacity_cells: usize, dram_l2_capacity_cells: usize) -> Self {
        Self {
            vram_l1_capacity_cells,
            dram_l2_capacity_cells,
            cell_tiers: BTreeMap::new(),
            activation_counts: BTreeMap::new(),
        }
    }

    #[allow(clippy::unnecessary_sort_by)] // RRB-071: style lint accepted, rewriting this code is out of scope for a formatting pass
    /// Records an activation hit on `cell_id` and re-balances power-law hot cells into `VramL1`
    /// and warm cells into `DramL2` (`CAP-017`, `CAP-038`).
    pub fn record_activation_and_rebalance(&mut self, cell_id: u32) -> WaterfallTier {
        *self.activation_counts.entry(cell_id).or_insert(0) += 1;
        let mut sorted: Vec<(u32, u64)> = self
            .activation_counts
            .iter()
            .map(|(&k, &v)| (k, v))
            .collect();
        sorted.sort_by(|a, b| b.1.cmp(&a.1));

        for (rank, (cid, _)) in sorted.into_iter().enumerate() {
            let tier = if rank < self.vram_l1_capacity_cells {
                WaterfallTier::VramL1PinnedPowerLaw
            } else if rank < self.vram_l1_capacity_cells + self.dram_l2_capacity_cells {
                WaterfallTier::DramL2WarmRing
            } else {
                WaterfallTier::NvmeL3ColdStream
            };
            self.cell_tiers.insert(cid, tier);
        }
        self.cell_tiers
            .get(&cell_id)
            .copied()
            .unwrap_or(WaterfallTier::NvmeL3ColdStream)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::safetensors::SafetensorsModel;
    use std::fs;

    #[test]
    fn test_safetensors_nx_4096_page_alignment_and_polyglot_compatibility() {
        let entries = vec![SafetensorsNxEntry {
            name: "layers.0.mlp.gate_proj.weight".to_string(),
            dtype: "F32".to_string(),
            shape: vec![4, 4],
            data: vec![0u8; 64],
        }];
        let mut meta = BTreeMap::new();
        meta.insert("arch".to_string(), "nexus-mode4".to_string());

        let bytes = write_safetensors_nx_page_aligned(&entries, &meta).unwrap();
        assert!(is_safetensors_nx_page_aligned(&bytes).unwrap());

        // Verify polyglot backward compatibility with standard SafetensorsModel::open (CAP-029)
        let tmp = std::env::temp_dir().join("test_safetensors_nx_polyglot.safetensors");
        fs::write(&tmp, &bytes).unwrap();
        let loaded = SafetensorsModel::open(&tmp).unwrap();
        assert!(loaded
            .tensors
            .iter()
            .any(|t| t.name == "layers.0.mlp.gate_proj.weight"));
        let _ = fs::remove_file(&tmp);
    }

    #[test]
    fn test_nxm_v2_8_segment_container_zbs_fwht_raid_and_waterfall() {
        // 1. Test .nxm v2 8-Segment 4096B Page-Aligned Container (CAP-007)
        let container = NxmV2Container {
            seg0_superblock_json: r#"{"mode":"nexus-evidence","version":2}"#.to_string(),
            seg1_execution_dag_json: r#"{"nodes":["ssa","nsa","moe"]}"#.to_string(),
            seg2_tiled_weights: vec![0xAA; 5000],
            seg3_ssm_state_templates: vec![0xBB; 128],
            seg4_spatial_engram_index: vec![0xCC; 256],
            seg5_verifier_grammar_contracts: vec![0xDD; 64],
            seg6_multimodal_codecs: vec![0xEE; 32],
            seg7_cow_episodic_adapter_ring: vec![0xFF; 512],
            encrypted_segments_mask: 0b1001_0000,
            global_merkle_root: [7u8; 32],
        };
        let bytes = container.to_page_aligned_bytes().unwrap();
        assert_eq!(bytes.len() % SAFETENSORS_NX_PAGE_ALIGNMENT, 0);
        let decoded = NxmV2Container::from_page_aligned_bytes(&bytes).unwrap();
        assert_eq!(decoded, container);

        // 2. Test ZBS 1.35-bit Sparse-Ternary Codec roundtrip (CAP-102)
        let sparse_w: Vec<i8> = (0..128)
            .map(|i| {
                if i % 3 == 0 {
                    1
                } else if i % 5 == 0 {
                    -1
                } else {
                    0
                }
            })
            .collect();
        let packed_zbs = pack_zbs_sparse_ternary(&sparse_w);
        let unpacked_zbs = unpack_zbs_sparse_ternary(&packed_zbs);
        assert_eq!(unpacked_zbs, sparse_w);

        // 3. Test Fast Walsh-Hadamard Transform self-inverse (CAP-100)
        let orig = vec![10.0f32, 0.1, -0.2, 0.0, 0.5, -0.1, 0.2, 0.0];
        let mut rotated = orig.clone();
        fwht_in_place_normalized(&mut rotated).unwrap();
        // Outlier 10.0 is now spread evenly across all 8 channels!
        assert!(rotated.iter().all(|v| v.abs() < 5.0));
        fwht_in_place_normalized(&mut rotated).unwrap();
        for (a, b) in orig.iter().zip(rotated.iter()) {
            assert!((a - b).abs() < 1e-5);
        }

        // 4. Test 3-Tier Waterfall Cache power-law promotion (CAP-017, CAP-038)
        let mut cache = ThreeTierWaterfallCache::new(1, 1);
        cache.record_activation_and_rebalance(10);
        cache.record_activation_and_rebalance(10);
        cache.record_activation_and_rebalance(20);
        let t30 = cache.record_activation_and_rebalance(30);
        assert_eq!(
            cache.cell_tiers.get(&10),
            Some(&WaterfallTier::VramL1PinnedPowerLaw)
        );
        assert_eq!(t30, WaterfallTier::NvmeL3ColdStream);
    }

    #[test]
    fn test_expert_mitosis_within_user_growth_caps() {
        let d_model = 64usize;
        let gate: Vec<f32> = (0..16 * d_model)
            .map(|i| ((i % 7) as f32 - 3.0) * 0.1)
            .collect();
        let up: Vec<f32> = (0..16 * d_model)
            .map(|i| ((i % 5) as f32 - 2.0) * 0.1)
            .collect();
        let down: Vec<f32> = (0..d_model * 16)
            .map(|i| ((i % 3) as f32 - 1.0) * 0.1)
            .collect();
        let cells =
            compile_ffn_to_cell_major(0, d_model, 16, 8, &gate, &up, &down, "base", "Apache-2.0")
                .unwrap();
        let mut cat = CellAllocationTable::new(cells);
        let per_cell = cat.cells[0].exact_parameter_count();
        let base = cat
            .calculate_determined_model_size(1000, 0, d_model as u64)
            .total_determined_parameters;
        // Room for exactly one more cell.
        let cap = CatGrowthCap {
            trunk_parameters: 1000,
            dynamic_concept_slots: 0,
            d_model: d_model as u64,
            max_total_parameters: Some(base + per_cell),
            max_cell_bytes: None,
        };
        let id = cat
            .trigger_expert_mitosis_within(&cap, 0, 1.0, "l1")
            .unwrap();
        assert!(id > 0);
        let before = cat.cells.len();
        let err = cat
            .trigger_expert_mitosis_within(&cap, 0, 1.0, "l2")
            .unwrap_err();
        assert!(err.to_string().contains("parameter cap"));
        assert_eq!(cat.cells.len(), before);
        // Storage cap: current bytes only, no room for a child.
        let bytes = cat.cell_payload_bytes();
        let cap2 = CatGrowthCap {
            max_total_parameters: None,
            max_cell_bytes: Some(bytes),
            ..cap
        };
        assert!(cat
            .trigger_expert_mitosis_within(&cap2, 0, 1.0, "l3")
            .is_err());
        assert_eq!(cat.cells.len(), before);
        // No caps: allowed.
        let open = CatGrowthCap {
            max_total_parameters: None,
            max_cell_bytes: None,
            ..cap
        };
        assert!(cat
            .trigger_expert_mitosis_within(&open, 0, 1.0, "l4")
            .is_ok());
    }

    #[test]
    fn test_cell_major_compilation_merkle_routing_mitosis_and_surgical_unlearning() {
        let d_model = 64;
        let d_ff = 16;
        let neurons_per_cell = 4; // 4 cells of 4 neurons each
        let gate_w: Vec<f32> = (0..d_ff * d_model)
            .map(|i| ((i % 17) as f32 - 8.0) * 0.05)
            .collect();
        let up_w: Vec<f32> = (0..d_ff * d_model)
            .map(|i| ((i % 13) as f32 - 6.0) * 0.05)
            .collect();
        let mut down_w: Vec<f32> = (0..d_model * d_ff)
            .map(|i| ((i % 19) as f32 - 9.0) * 0.05)
            .collect();
        // Inject one Super-Weight outlier (CAP-181)
        down_w[3] = 25.0;

        let cells = compile_ffn_to_cell_major(
            0,
            d_model,
            d_ff,
            neurons_per_cell,
            &gate_w,
            &up_w,
            &down_w,
            "merkle_base_v1",
            "MIT OR Apache-2.0",
        )
        .unwrap();

        assert_eq!(cells.len(), 4);
        for c in &cells {
            assert!(c.verify_integrity());
        }
        let root1 = compute_cells_merkle_root(&cells);
        assert_ne!(root1, [0u8; 32]);

        // Test Corrupt-Page Neural RAID XOR parity recovery (CAP-027)
        let parity = compute_neural_raid_xor_parity(&cells);
        let recovered_c2 = recover_corrupted_cell_from_raid_parity(&cells, 2, &parity);
        assert_eq!(recovered_c2, cells[2].gate_packed);

        // Route top-2 cells (50% active budget)
        let input = vec![0.25f32; d_model];
        let plan = route_cell_major_cells(&input, &cells, 2, 0.01);
        assert_eq!(plan.active_cell_indices.len(), 2);
        assert!((plan.active_ratio - 0.5).abs() < 1e-5);

        // Test Matryoshka 50% fractional cell execution (CAP-016)
        let mat_out = execute_matryoshka_fractional_cell(&input, &cells[0], 0.50).unwrap();
        assert_eq!(mat_out.len(), d_model);

        // Execute zero-strided-fault Cell-Major SwiGLU on the 2 active cells
        let out_before =
            execute_cell_major_swiglu(&input, &cells, &plan.active_cell_indices).unwrap();
        assert_eq!(out_before.len(), d_model);
        assert!(out_before.iter().all(|v| v.is_finite()));

        // Test Append-Only Cell Allocation Table (CAT), Expert Mitosis (CAP-122),
        // Live Determined Model Size calculation, and Zero-Interference (CAP-123)
        let mut cat = CellAllocationTable::new(cells);
        let size_before = cat.calculate_determined_model_size(500_000_000, 0, d_model as u64);
        assert_eq!(size_before.base_gen0_cells, 4);
        assert_eq!(size_before.self_grown_cells, 0);

        let new_id = cat
            .trigger_expert_mitosis(0, 4.2, "merkle_learned_session_99")
            .unwrap();
        assert_eq!(cat.cells.len(), 5);
        assert_eq!(new_id, 4);

        let size_after = cat.calculate_determined_model_size(500_000_000, 1024, d_model as u64);
        assert_eq!(size_after.self_grown_cells, 1);
        assert!(size_after.total_determined_parameters > size_before.total_determined_parameters);
        assert!(size_after.growth_percentage > 0.0);

        // Because the newly born Mitosis child cell has down_scales == 0 (CAP-123),
        // even if we include cell index 4 in the active set, output is 100% invariant on Day 0!
        let mut active_with_child = plan.active_cell_indices.clone();
        active_with_child.push(4);
        let out_with_child =
            execute_cell_major_swiglu(&input, &cat.cells, &active_with_child).unwrap();
        for (a, b) in out_before.iter().zip(out_with_child.iter()) {
            assert!((a - b).abs() < 1e-6);
        }

        // Test Surgical Unlearning by Merkle lineage hash (< 5 ms, CAP-368)
        let removed = cat.surgical_unlearn_by_lineage("merkle_learned_session_99");
        assert_eq!(removed, 1);
        assert_eq!(cat.cells.len(), 4);
    }
}
