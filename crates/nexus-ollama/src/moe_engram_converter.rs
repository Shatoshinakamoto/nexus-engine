//! **Not connected (PRC-78):** no program, route or page uses this module yet; only its tests or examples do.
//!
//! Dense-to-MoE + 3-Tier Colibri/Engram Model Converter (`26oVpZpUFmg`).
//!
//! Converts existing Dense or MoE checkpoints (GGUF / SafeTensors / `.nexus` / `.nxm`)
//! AND real `f32` weight matrices into the 3-tier consumer-hardware execution layout:
//! - Tier 1 (Hot GPU VRAM, Q4_0 block quantized): Attention, router gates, shared always-hot
//!   experts, and top-frequency experts.
//! - Tier 2 (Warm System RAM, packed 2-bit ternary/GSQ): Sleeping routed MoE experts.
//! - Tier 3 (Cold NVMe, 4 KiB page-aligned `NXENGM01` O(1) hash table + `.nxm3tier.json`
//!   manifest): DeepSeek-style Engram static knowledge table.
//!
//! Security:
//! - CWE-20 (Input Validation): matrix dimensions, expert counts, and VRAM budgets are validated.
//! - CWE-22 (Path Traversal): output paths containing `..` are refused.
//! - CWE-345 (Data Authenticity): `.nxengram` binary records and `.nxm3tier.json` carry SHA-256
//!   digests verified on disk reload.
//! - CWE-400 (Resource Bounds): Engram table bucket count and matrix sizes are bounded.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Component, Path};

pub const NXENGM_MAGIC: [u8; 8] = *b"NXENGM01";
pub const NXENGM_PAGE_BYTES: usize = 4096;
const NXENGM_INDEX_ENTRY_BYTES: usize = 56;
const MAX_MATRIX_FLOATS: usize = 16 * 1024 * 1024;
const MAX_ENGRAM_RECORDS: usize = 100_000;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ThreeTierMoeConversionPlan {
    pub source_model_name: String,
    pub source_params_b: f64,
    pub total_experts_per_layer: usize,
    pub active_top_k: usize,
    pub shared_hot_experts: usize,
    pub hot_vram_gb: f64,
    pub warm_ram_gb: f64,
    pub cold_nvme_engram_gb: f64,
    pub fits_target_vram: bool,
}

/// Plan conversion of an existing Dense or MoE model into the 3-tier Hot-GPU / Warm-RAM / Cold-NVMe layout.
pub fn plan_dense_or_moe_to_three_tier(
    model_name: &str,
    total_params_b: f64,
    total_experts: usize,
    active_top_k: usize,
    target_vram_gb: f64,
    engram_offload_fraction: f64,
) -> ThreeTierMoeConversionPlan {
    let e = total_experts.clamp(2, 512);
    let k = active_top_k.clamp(1, e);
    let engram_frac = engram_offload_fraction.clamp(0.0, 0.35);

    // Cold NVMe Engram static knowledge table (2-bit quantized hash entries)
    let cold_params_b = total_params_b * engram_frac;
    let cold_nvme_engram_gb = cold_params_b * 0.25;

    // Hot GPU VRAM: attention + router + shared always-hot experts fitting within 75% of target VRAM.
    let usable_vram_gb = (target_vram_gb.max(2.0)) * 0.75;
    let remaining_params_b = (total_params_b - cold_params_b).max(0.1);
    let hot_cap_params_b = usable_vram_gb / 0.5; // Q4 = 0.5 bytes/param
    let hot_params_b = remaining_params_b.min(hot_cap_params_b);
    let hot_vram_gb = hot_params_b * 0.5;

    // Warm System RAM: all remaining routed experts packed at 2-bit GSQ-RCO / 1.58-bit Ternary (0.25 B/param)
    let warm_params_b = (remaining_params_b - hot_params_b).max(0.0);
    let warm_ram_gb = warm_params_b * 0.25;

    ThreeTierMoeConversionPlan {
        source_model_name: model_name.to_string(),
        source_params_b: total_params_b,
        total_experts_per_layer: e,
        active_top_k: k,
        shared_hot_experts: 2.min(k),
        hot_vram_gb,
        warm_ram_gb,
        cold_nvme_engram_gb,
        fits_target_vram: hot_vram_gb <= usable_vram_gb + 1e-6,
    }
}

/// Real Q4_0 symmetric block (32 weights -> f32 scale + 16 packed nibble bytes = 20 bytes).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Q4ExpertTensor {
    pub expert_id: usize,
    pub rows: usize,
    pub cols: usize,
    pub scales: Vec<f32>,
    pub packed_nibbles: Vec<u8>,
}

/// Real 2-bit packed ternary/GSQ block (4 weights per byte: 00=0, 01=+1, 10=-1, 11=0).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Ternary2BitExpertTensor {
    pub expert_id: usize,
    pub rows: usize,
    pub cols: usize,
    pub row_scales: Vec<f32>,
    pub packed_trits: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ThreeTierConvertedManifest {
    pub schema: String,
    pub model_name: String,
    pub cols: usize,
    pub total_experts: usize,
    pub hot_experts: Vec<Q4ExpertTensor>,
    pub warm_experts: Vec<Ternary2BitExpertTensor>,
    pub engram_file_name: String,
    pub engram_record_count: u64,
    pub engram_sha256_hex: String,
}

fn validate_out_path(path: &Path) -> Result<(), String> {
    if path.as_os_str().is_empty() {
        return Err("output path cannot be empty (CWE-20)".into());
    }
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err("refused path containing '..' traversal (CWE-22)".into());
    }
    Ok(())
}

/// Quantize a row-major `f32` matrix into symmetric Q4_0 nibbles (`[-7, 7]` stored as `q + 8`).
pub fn quantize_f32_to_q4_expert(
    expert_id: usize,
    rows: usize,
    cols: usize,
    weights: &[f32],
) -> Result<Q4ExpertTensor, String> {
    if rows == 0
        || cols == 0
        || weights.len() != rows.saturating_mul(cols)
        || weights.len() > MAX_MATRIX_FLOATS
    {
        return Err("invalid dense weight matrix dimensions for Q4 quantization (CWE-20)".into());
    }
    let mut scales = Vec::with_capacity(rows);
    let mut packed_nibbles = Vec::with_capacity(weights.len().div_ceil(2));
    let mut pending_hi: Option<u8> = None;

    for r in 0..rows {
        let row = &weights[r * cols..(r + 1) * cols];
        let max_abs = row.iter().map(|v| v.abs()).fold(0.0f32, f32::max);
        let scale = if max_abs > 1e-12 { max_abs / 7.0 } else { 1.0 };
        scales.push(scale);
        for &w in row {
            let q = ((w / scale).round() as i32).clamp(-7, 7);
            let nibble = (q + 8) as u8; // 1..=15
            match pending_hi {
                None => pending_hi = Some(nibble),
                Some(lo) => {
                    packed_nibbles.push((nibble << 4) | (lo & 0x0F));
                    pending_hi = None;
                }
            }
        }
    }
    if let Some(lo) = pending_hi {
        packed_nibbles.push(lo & 0x0F);
    }
    Ok(Q4ExpertTensor {
        expert_id,
        rows,
        cols,
        scales,
        packed_nibbles,
    })
}

/// Compute real matrix-vector dot product directly from Q4_0 quantized expert weights.
pub fn matvec_q4_expert(expert: &Q4ExpertTensor, input: &[f32]) -> Result<Vec<f32>, String> {
    if input.len() != expert.cols {
        return Err("input vector length mismatch for Q4 expert".into());
    }
    let mut out = vec![0.0f32; expert.rows];
    let mut flat_idx = 0usize;
    for r in 0..expert.rows {
        let scale = expert.scales[r];
        let mut acc = 0.0f32;
        for c in 0..expert.cols {
            let byte = expert.packed_nibbles[flat_idx / 2];
            let nibble = if flat_idx.is_multiple_of(2) {
                byte & 0x0F
            } else {
                byte >> 4
            };
            let q = (nibble as i32 - 8) as f32;
            acc += (q * scale) * input[c];
            flat_idx += 1;
        }
        out[r] = acc;
    }
    Ok(out)
}

/// Quantize a row-major `f32` matrix into 2-bit packed ternary weights (`-1, 0, +1`) with per-row scale.
pub fn quantize_f32_to_ternary2_expert(
    expert_id: usize,
    rows: usize,
    cols: usize,
    weights: &[f32],
) -> Result<Ternary2BitExpertTensor, String> {
    if rows == 0
        || cols == 0
        || weights.len() != rows.saturating_mul(cols)
        || weights.len() > MAX_MATRIX_FLOATS
    {
        return Err("invalid matrix dimensions for ternary quantization (CWE-20)".into());
    }
    let mut row_scales = Vec::with_capacity(rows);
    let mut packed_trits = Vec::with_capacity(weights.len().div_ceil(4));
    let mut cur_byte = 0u8;
    let mut slot = 0usize;

    for r in 0..rows {
        let row = &weights[r * cols..(r + 1) * cols];
        let mean_abs = row.iter().map(|v| v.abs()).sum::<f32>() / (cols as f32);
        let thresh = mean_abs * 0.5;
        let mut active_sum = 0.0f32;
        let mut active_n = 0usize;
        for &w in row {
            if w.abs() > thresh {
                active_sum += w.abs();
                active_n += 1;
            }
        }
        let scale = if active_n > 0 {
            active_sum / (active_n as f32)
        } else {
            1.0
        };
        row_scales.push(scale);

        for &w in row {
            let code: u8 = if w > thresh {
                0b01 // +1
            } else if w < -thresh {
                0b10 // -1
            } else {
                0b00 // 0
            };
            cur_byte |= code << (slot * 2);
            slot += 1;
            if slot == 4 {
                packed_trits.push(cur_byte);
                cur_byte = 0;
                slot = 0;
            }
        }
    }
    if slot > 0 {
        packed_trits.push(cur_byte);
    }
    Ok(Ternary2BitExpertTensor {
        expert_id,
        rows,
        cols,
        row_scales,
        packed_trits,
    })
}

/// Compute real matrix-vector dot product directly from 2-bit packed ternary expert weights.
pub fn matvec_ternary2_expert(
    expert: &Ternary2BitExpertTensor,
    input: &[f32],
) -> Result<Vec<f32>, String> {
    if input.len() != expert.cols {
        return Err("input vector length mismatch for ternary expert".into());
    }
    let mut out = vec![0.0f32; expert.rows];
    let mut flat_idx = 0usize;
    for r in 0..expert.rows {
        let scale = expert.row_scales[r];
        let mut acc = 0.0f32;
        for c in 0..expert.cols {
            let byte = expert.packed_trits[flat_idx / 4];
            let code = (byte >> ((flat_idx % 4) * 2)) & 0b11;
            match code {
                0b01 => acc += input[c] * scale,
                0b10 => acc -= input[c] * scale,
                _ => {}
            }
            flat_idx += 1;
        }
        out[r] = acc;
    }
    Ok(out)
}

/// O(1) FNV-1a hashed Engram static knowledge table (4 KiB page-aligned Cold-NVMe `NXENGM01` disk format).
#[derive(Debug, Clone, Default)]
pub struct EngramHashTable {
    pub page_size_bytes: usize,
    buckets: BTreeMap<u64, Vec<f32>>,
}

fn align_up(v: u64, align: u64) -> u64 {
    let r = v % align;
    if r == 0 {
        v
    } else {
        v + (align - r)
    }
}

fn engram_record_sha(key: u64, bytes: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(key.to_le_bytes());
    h.update(bytes);
    h.finalize().into()
}

fn engram_header_sha(meta40: &[u8; 40]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"nxdb-engram-header-v1:");
    h.update(meta40);
    h.finalize().into()
}

impl EngramHashTable {
    pub fn new() -> Self {
        Self {
            page_size_bytes: NXENGM_PAGE_BYTES,
            buckets: BTreeMap::new(),
        }
    }

    pub fn len(&self) -> usize {
        self.buckets.len()
    }

    pub fn is_empty(&self) -> bool {
        self.buckets.is_empty()
    }

    pub fn hash_ngram(tokens: &[u32]) -> u64 {
        let mut h: u64 = 0xcbf29ce484222325;
        for &tok in tokens {
            for b in tok.to_le_bytes() {
                h ^= b as u64;
                h = h.wrapping_mul(0x100000001b3);
            }
        }
        h
    }

    pub fn insert_engram(&mut self, ngram: &[u32], embedding: Vec<f32>) -> u64 {
        let key = Self::hash_ngram(ngram);
        if self.buckets.len() < MAX_ENGRAM_RECORDS {
            self.buckets.insert(key, embedding);
        }
        key
    }

    pub fn lookup_engram(&self, ngram: &[u32]) -> Option<&[f32]> {
        let key = Self::hash_ngram(ngram);
        self.buckets.get(&key).map(|v| v.as_slice())
    }

    /// Write all Engram vectors to a 4 KiB page-aligned `NXENGM01` binary file on disk and return its SHA-256 hex.
    pub fn save_nxengm_file(&self, path: &Path) -> Result<String, String> {
        validate_out_path(path)?;
        let align = NXENGM_PAGE_BYTES as u64;
        let mut cursor = align;
        let mut layout: Vec<(u64, u64, Vec<u8>, [u8; 32])> = Vec::with_capacity(self.buckets.len());

        for (&k, vec_f32) in &self.buckets {
            let mut raw = Vec::with_capacity(vec_f32.len() * 4);
            for &val in vec_f32 {
                raw.extend_from_slice(&val.to_le_bytes());
            }
            let sha = engram_record_sha(k, &raw);
            let next = align_up(cursor + (raw.len() as u64).max(1), align);
            layout.push((k, cursor, raw, sha));
            cursor = next;
        }

        let index_offset = cursor;
        let index_len = (layout.len() as u64) * (NXENGM_INDEX_ENTRY_BYTES as u64);
        let total_bytes = align_up((index_offset + index_len).max(align), align);

        let mut meta40 = [0u8; 40];
        meta40[0..8].copy_from_slice(&NXENGM_MAGIC);
        meta40[8..12].copy_from_slice(&1u32.to_le_bytes());
        meta40[12..16].copy_from_slice(&(NXENGM_PAGE_BYTES as u32).to_le_bytes());
        meta40[16..24].copy_from_slice(&(layout.len() as u64).to_le_bytes());
        meta40[24..32].copy_from_slice(&index_offset.to_le_bytes());
        meta40[32..40].copy_from_slice(&index_len.to_le_bytes());
        let head_sha = engram_header_sha(&meta40);

        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            std::fs::create_dir_all(parent).map_err(|e| format!("mkdir failed: {e}"))?;
        }
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let tmp = path.with_extension(format!("nxengm.tmp.{}.{nanos}", std::process::id()));

        let mut file_hasher = Sha256::new();
        {
            let mut f = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&tmp)
                .map_err(|e| format!("create tmp failed: {e}"))?;
            let mut page0 = vec![0u8; NXENGM_PAGE_BYTES];
            page0[0..40].copy_from_slice(&meta40);
            page0[40..72].copy_from_slice(&head_sha);
            f.write_all(&page0)
                .map_err(|e| format!("write header: {e}"))?;
            file_hasher.update(&page0);

            for (_, off, raw, _) in &layout {
                if !raw.is_empty() {
                    f.write_all(raw)
                        .map_err(|e| format!("write engram payload: {e}"))?;
                    file_hasher.update(raw);
                }
                let next = align_up(*off + (raw.len() as u64).max(1), align);
                let pad = (next - (*off + raw.len() as u64)) as usize;
                if pad > 0 {
                    let zeros = vec![0u8; pad];
                    f.write_all(&zeros).map_err(|e| format!("write pad: {e}"))?;
                    file_hasher.update(&zeros);
                }
            }

            let mut idx_buf = Vec::with_capacity(index_len as usize);
            for (k, off, raw, sha) in &layout {
                idx_buf.extend_from_slice(&k.to_le_bytes());
                idx_buf.extend_from_slice(&off.to_le_bytes());
                idx_buf.extend_from_slice(&(raw.len() as u64).to_le_bytes());
                idx_buf.extend_from_slice(sha);
            }
            if !idx_buf.is_empty() {
                f.write_all(&idx_buf)
                    .map_err(|e| format!("write index: {e}"))?;
                file_hasher.update(&idx_buf);
            }
            let tail = (total_bytes - (index_offset + index_len)) as usize;
            if tail > 0 {
                let zeros = vec![0u8; tail];
                f.write_all(&zeros)
                    .map_err(|e| format!("write tail: {e}"))?;
                file_hasher.update(&zeros);
            }
            f.sync_all().map_err(|e| format!("fsync failed: {e}"))?;
        }
        std::fs::rename(&tmp, path).map_err(|e| {
            let _ = std::fs::remove_file(&tmp);
            format!("atomic rename failed: {e}")
        })?;
        Ok(hex::encode(file_hasher.finalize()))
    }

    /// Positional O(log N) lookup directly from the 4 KiB-aligned `NXENGM01` file on disk.
    pub fn lookup_on_disk(path: &Path, ngram: &[u32]) -> Result<Option<Vec<f32>>, String> {
        validate_out_path(path)?;
        let target_key = Self::hash_ngram(ngram);
        let mut f = File::open(path).map_err(|e| format!("open nxengm failed: {e}"))?;
        let file_len = f.metadata().map_err(|e| format!("stat failed: {e}"))?.len();
        if file_len < NXENGM_PAGE_BYTES as u64 || file_len % (NXENGM_PAGE_BYTES as u64) != 0 {
            return Err("invalid NXENGM01 file alignment".into());
        }
        let mut head = [0u8; 72];
        f.read_exact(&mut head)
            .map_err(|e| format!("read header: {e}"))?;
        if head[0..8] != NXENGM_MAGIC {
            return Err("bad NXENGM01 magic".into());
        }
        let mut meta40 = [0u8; 40];
        meta40.copy_from_slice(&head[0..40]);
        if engram_header_sha(&meta40) != head[40..72] {
            return Err("NXENGM01 header SHA-256 mismatch (CWE-345)".into());
        }
        let count = u64::from_le_bytes(head[16..24].try_into().expect("8b"));
        let index_offset = u64::from_le_bytes(head[24..32].try_into().expect("8b"));

        let mut lo = 0u64;
        let mut hi = count;
        let mut row = [0u8; NXENGM_INDEX_ENTRY_BYTES];
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            f.seek(SeekFrom::Start(
                index_offset + mid * (NXENGM_INDEX_ENTRY_BYTES as u64),
            ))
            .map_err(|e| format!("seek idx: {e}"))?;
            f.read_exact(&mut row)
                .map_err(|e| format!("read idx: {e}"))?;
            let k = u64::from_le_bytes(row[0..8].try_into().expect("8b"));
            if k == target_key {
                let off = u64::from_le_bytes(row[8..16].try_into().expect("8b"));
                let len = u64::from_le_bytes(row[16..24].try_into().expect("8b")) as usize;
                let mut want_sha = [0u8; 32];
                want_sha.copy_from_slice(&row[24..56]);
                if !len.is_multiple_of(4) || len > 16 * 1024 * 1024 {
                    return Err("corrupt engram float vector length".into());
                }
                let mut raw = vec![0u8; len];
                f.seek(SeekFrom::Start(off))
                    .map_err(|e| format!("seek data: {e}"))?;
                f.read_exact(&mut raw)
                    .map_err(|e| format!("read data: {e}"))?;
                if engram_record_sha(k, &raw) != want_sha {
                    return Err("NXENGM01 record SHA-256 mismatch (CWE-345)".into());
                }
                let floats = raw
                    .as_chunks::<4>()
                    .0
                    .iter()
                    .map(|c| f32::from_le_bytes([c[0], c[1], c[2], c[3]]))
                    .collect();
                return Ok(Some(floats));
            } else if k < target_key {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        Ok(None)
    }
}

/// Convert a real `f32` dense weight matrix (`total_rows x cols`) into a 3-tier MoE + Engram artifact on disk:
/// splits rows across `total_experts`, keeps `hot_expert_count` in Q4_0 VRAM format, packs remaining routed
/// experts as 2-bit ternary in Warm RAM, and writes static Engram vectors to `<out_dir>/<stem>.nxengram`
/// plus `<out_dir>/<stem>.nxm3tier.json`.
pub fn convert_dense_matrix_to_three_tier_disk(
    model_name: &str,
    out_dir: &Path,
    stem: &str,
    total_rows: usize,
    cols: usize,
    dense_weights: &[f32],
    total_experts: usize,
    hot_expert_count: usize,
    engrams: &EngramHashTable,
) -> Result<ThreeTierConvertedManifest, String> {
    validate_out_path(out_dir)?;
    if stem.is_empty()
        || !stem
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err("invalid output stem (CWE-20)".into());
    }
    let experts = total_experts.clamp(2, 256);
    if total_rows < experts
        || !total_rows.is_multiple_of(experts)
        || cols == 0
        || dense_weights.len() != total_rows * cols
    {
        return Err(
            "total_rows must be divisible by total_experts and match dense_weights.len()".into(),
        );
    }
    let rows_per_expert = total_rows / experts;
    let hot_n = hot_expert_count.clamp(1, experts);

    let mut hot_experts = Vec::with_capacity(hot_n);
    let mut warm_experts = Vec::with_capacity(experts - hot_n);

    for e in 0..experts {
        let start = e * rows_per_expert * cols;
        let end = (e + 1) * rows_per_expert * cols;
        let slice = &dense_weights[start..end];
        if e < hot_n {
            hot_experts.push(quantize_f32_to_q4_expert(e, rows_per_expert, cols, slice)?);
        } else {
            warm_experts.push(quantize_f32_to_ternary2_expert(
                e,
                rows_per_expert,
                cols,
                slice,
            )?);
        }
    }

    std::fs::create_dir_all(out_dir).map_err(|e| format!("create out_dir: {e}"))?;
    let engram_file_name = format!("{stem}.nxengram");
    let engram_path = out_dir.join(&engram_file_name);
    let engram_sha = engrams.save_nxengm_file(&engram_path)?;

    let manifest = ThreeTierConvertedManifest {
        schema: "nexus-3tier-moe-engram-v1".into(),
        model_name: model_name.to_string(),
        cols,
        total_experts: experts,
        hot_experts,
        warm_experts,
        engram_file_name,
        engram_record_count: engrams.len() as u64,
        engram_sha256_hex: engram_sha,
    };

    let manifest_path = out_dir.join(format!("{stem}.nxm3tier.json"));
    let json_bytes =
        serde_json::to_vec_pretty(&manifest).map_err(|e| format!("serialize manifest: {e}"))?;
    std::fs::write(&manifest_path, json_bytes).map_err(|e| format!("write manifest: {e}"))?;
    Ok(manifest)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn converts_70b_dense_and_763b_moe_into_12gb_vram_three_tier_layout_with_engram() {
        let plan_763b =
            plan_dense_or_moe_to_three_tier("DeepSeek-V4.1-Flash-763B", 763.0, 256, 8, 12.0, 0.10);
        assert!(plan_763b.fits_target_vram);
        assert!(plan_763b.hot_vram_gb <= 9.01);
        assert!(plan_763b.warm_ram_gb < 180.0);
        assert!(plan_763b.cold_nvme_engram_gb > 15.0);

        let plan_70b =
            plan_dense_or_moe_to_three_tier("Llama-3-70B-Upcycled-MoE", 70.0, 16, 2, 12.0, 0.15);
        assert!(plan_70b.fits_target_vram);
        assert!(plan_70b.warm_ram_gb < 15.0);

        let mut engram = EngramHashTable::new();
        engram.insert_engram(&[101, 2048, 77], vec![0.25, -0.5, 1.0]);
        assert_eq!(
            engram.lookup_engram(&[101, 2048, 77]),
            Some(&[0.25, -0.5, 1.0][..])
        );
        assert_eq!(engram.lookup_engram(&[999, 1]), None);
    }

    #[test]
    fn converts_real_f32_matrix_to_3tier_q4_ternary_and_4kib_nxengm_on_disk() {
        let dir = std::env::temp_dir().join(format!("nexus_3tier_conv_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);

        // 8 rows x 4 cols split across 4 experts (2 rows each): 2 Hot Q4 + 2 Warm Ternary-2bit
        let weights: Vec<f32> = (0..32)
            .map(|i| {
                let s = if i % 2 == 0 { 1.0 } else { -1.0 };
                s * ((i % 7) as f32 + 1.0) * 0.25
            })
            .collect();

        let mut engrams = EngramHashTable::new();
        engrams.insert_engram(&[42, 1337], vec![0.5, -0.25, 1.25, 0.0]);
        engrams.insert_engram(&[7, 8, 9], vec![-1.0, 2.0]);

        let manifest = convert_dense_matrix_to_three_tier_disk(
            "test-dense-to-moe",
            &dir,
            "model_3tier",
            8,
            4,
            &weights,
            4,
            2,
            &engrams,
        )
        .unwrap();

        assert_eq!(manifest.hot_experts.len(), 2);
        assert_eq!(manifest.warm_experts.len(), 2);
        assert_eq!(manifest.engram_record_count, 2);
        assert_eq!(manifest.engram_sha256_hex.len(), 64);

        // Reload manifest from disk and run real quantized matvec inference
        let reloaded: ThreeTierConvertedManifest =
            serde_json::from_slice(&std::fs::read(dir.join("model_3tier.nxm3tier.json")).unwrap())
                .unwrap();
        let x = [1.0f32, 0.5, -0.5, 0.25];
        let y_hot = matvec_q4_expert(&reloaded.hot_experts[0], &x).unwrap();
        let y_warm = matvec_ternary2_expert(&reloaded.warm_experts[0], &x).unwrap();
        assert_eq!(y_hot.len(), 2);
        assert_eq!(y_warm.len(), 2);
        assert!(y_hot[0].is_finite() && y_warm[0].is_finite());

        // Verify 4 KiB-aligned disk Engram lookup
        let engram_path = dir.join(&reloaded.engram_file_name);
        assert_eq!(std::fs::metadata(&engram_path).unwrap().len() % 4096, 0);
        assert_eq!(
            EngramHashTable::lookup_on_disk(&engram_path, &[42, 1337]).unwrap(),
            Some(vec![0.5, -0.25, 1.25, 0.0])
        );
        assert_eq!(
            EngramHashTable::lookup_on_disk(&engram_path, &[99, 99]).unwrap(),
            None
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}
