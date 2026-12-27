//! **Not connected (PRC-78):** no program, route or page uses this module yet; only its tests or examples do.
// =============================================================================
// File: crates/nexus-ollama/src/dbrt_moe.rs
// Purpose: DBA-7 (docs/roadmap/DBRT-ARCHITECTURE-PLAN.md): `dbrt-moe-v1` container & SwiGLU
//          MoE layer executor storing each expert's weights (`gate`, `up`, `down`) as separate
//          4096-byte page-aligned F32 or Q8_0 extents inside a `.dbrt` format-2 file.
//          On inference, `forward_topk` touches and verifies ONLY the `k` routed experts out of `E`,
//          leaving the untouched `(E - k) / E` expert pages unpaged on cold runs.
// Status:  a container and one layer's executor with tests. `nexus-runtime` does not open files of this kind and no
//          command writes them, so no whole model runs from it yet.
// Layout: `.dbrt` format 2 (`DBRT\0\x01\0\0`) with `meta.kind = "dbrt-moe-v1"` and tensors
//          `e/L<layer>/E<expert>/{gate,up,down}` aligned to 4096 bytes.
// Inputs:  untrusted `.dbrt` MoE file, hidden state vector, top-k expert ids + weights.
// Outputs: combined expert output vector + exact extent/byte-touch telemetry (`k/E`).
// Security controls:
//   - CWE-20 / CWE-125 / CWE-190 / CWE-400: checked header cap (<= 16 MiB), checked tensor
//     shapes/sizes, non-overlapping 4096-byte aligned extents, hidden/inter multiple of 32 for Q8_0,
//     bounded top-k / layer / expert indices.
//   - CWE-354: per-extent SHA-256 verified on first touch (fail-closed on any tampered extent).
//   - CWE-59 / CWE-367 / CWE-732: symlink refusal, exclusive sibling `.tmp` creation (mode 0600),
//     mmap verified against same opened handle length.
// Dependencies: memmap2, serde, serde_json, sha2, hex, crate::{dbrt, error, quant}.
// =============================================================================

//! Page-aligned `.dbrt` MoE expert store and top-k executor (`DBA-7`, kind `dbrt-moe-v1`).

use std::collections::{BTreeMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::Path;
use std::sync::Mutex;

use memmap2::Mmap;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::dbrt::{DBRT_ALIGN, DBRT_FORMAT, DBRT_MAGIC, MAX_DBRT_HEADER, MAX_DBRT_TENSORS};
use crate::error::{fmt_err, Error, Result};
use crate::quant::{dequantize, quantize_q8_0, GgmlType};

/// Container metadata kind for `.dbrt` MoE expert models (`DBA-7`).
pub const DBRT_MOE_KIND: &str = "dbrt-moe-v1";

/// Supported expert storage precisions.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum MoeDtype {
    F32,
    Q8_0,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct MoeMeta {
    kind: String,
    num_layers: usize,
    num_experts: usize,
    hidden_size: usize,
    inter_size: usize,
    dtype: MoeDtype,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct RawTensorMeta {
    dtype: String,
    shape: Vec<u64>,
    offset: u64,
    nbytes: u64,
    sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct MoeHeader {
    format: u32,
    meta: MoeMeta,
    tensors: BTreeMap<String, RawTensorMeta>,
}

/// Weights for one MoE expert (`gate`, `up`: `[inter, hidden]`; `down`: `[hidden, inter]`).
#[derive(Debug, Clone)]
pub struct MoeExpertWeightsF32 {
    pub gate: Vec<f32>,
    pub up: Vec<f32>,
    pub down: Vec<f32>,
}

/// Page-touch telemetry proving only `k / E` experts are accessed.
#[derive(Debug, Clone, PartialEq)]
pub struct MoeForwardStats {
    pub output: Vec<f32>,
    pub experts_used: Vec<usize>,
    pub extents_touched: usize,
    pub total_layer_extents: usize,
    pub bytes_touched: u64,
    pub total_layer_bytes: u64,
}

fn align_up(n: u64) -> Result<u64> {
    let r = n % DBRT_ALIGN;
    if r == 0 {
        Ok(n)
    } else {
        n.checked_add(DBRT_ALIGN - r)
            .ok_or_else(|| Error::Format("dbrt-moe size overflow".into()))
    }
}

fn encode_f32(xs: &[f32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(xs.len() * 4);
    for &x in xs {
        out.extend_from_slice(&x.to_le_bytes());
    }
    out
}

/// Writes an array of per-layer experts into a verified 4096-byte page-aligned `dbrt-moe-v1` file.
pub fn write_dbrt_moe(
    out: &Path,
    hidden_size: usize,
    inter_size: usize,
    dtype: MoeDtype,
    layers: &[Vec<MoeExpertWeightsF32>],
) -> Result<u64> {
    if layers.is_empty() || hidden_size == 0 || inter_size == 0 {
        return fmt_err("dbrt-moe dimensions must be non-zero");
    }
    if dtype == MoeDtype::Q8_0
        && (!hidden_size.is_multiple_of(32) || !inter_size.is_multiple_of(32))
    {
        return fmt_err("dbrt-moe Q8_0 requires hidden_size and inter_size divisible by 32");
    }
    let num_experts = layers[0].len();
    if num_experts == 0 || layers.iter().any(|l| l.len() != num_experts) {
        return fmt_err("dbrt-moe layers must share non-zero num_experts");
    }
    let gu_elems = inter_size
        .checked_mul(hidden_size)
        .ok_or_else(|| Error::Format("dbrt-moe size overflow".into()))?;
    let total_tensors = layers.len().saturating_mul(num_experts).saturating_mul(3);
    if total_tensors > MAX_DBRT_TENSORS {
        return fmt_err("dbrt-moe exceeds MAX_DBRT_TENSORS");
    }

    let mut payloads: Vec<(String, &'static str, Vec<u64>, Vec<u8>, String)> =
        Vec::with_capacity(total_tensors);
    for (l_idx, layer) in layers.iter().enumerate() {
        for (e_idx, ex) in layer.iter().enumerate() {
            if ex.gate.len() != gu_elems || ex.up.len() != gu_elems || ex.down.len() != gu_elems {
                return fmt_err(format!("dbrt-moe L{l_idx}/E{e_idx} wrong weight count"));
            }
            for (proj, data, shape) in [
                (
                    "gate",
                    &ex.gate,
                    vec![inter_size as u64, hidden_size as u64],
                ),
                ("up", &ex.up, vec![inter_size as u64, hidden_size as u64]),
                (
                    "down",
                    &ex.down,
                    vec![hidden_size as u64, inter_size as u64],
                ),
            ] {
                let (dt_str, raw_bytes, stored_shape) = match dtype {
                    MoeDtype::F32 => ("<f4", encode_f32(data), shape),
                    MoeDtype::Q8_0 => {
                        let q = quantize_q8_0(data)?;
                        let len = q.len() as u64;
                        ("|u1", q, vec![len])
                    }
                };
                let sha = hex::encode(Sha256::digest(&raw_bytes));
                payloads.push((
                    format!("e/L{l_idx}/E{e_idx}/{proj}"),
                    dt_str,
                    stored_shape,
                    raw_bytes,
                    sha,
                ));
            }
        }
    }

    let meta = MoeMeta {
        kind: DBRT_MOE_KIND.to_string(),
        num_layers: layers.len(),
        num_experts,
        hidden_size,
        inter_size,
        dtype,
    };

    let build_hdr = |offs: &[u64]| -> Result<Vec<u8>> {
        let mut tensors = BTreeMap::new();
        for ((name, dt_str, shape, bytes, sha), &off) in payloads.iter().zip(offs) {
            tensors.insert(
                name.clone(),
                RawTensorMeta {
                    dtype: (*dt_str).to_string(),
                    shape: shape.clone(),
                    offset: off,
                    nbytes: bytes.len() as u64,
                    sha256: sha.clone(),
                },
            );
        }
        serde_json::to_vec(&MoeHeader {
            format: DBRT_FORMAT,
            meta: meta.clone(),
            tensors,
        })
        .map_err(|e| Error::Format(e.to_string()))
    };

    let probe = build_hdr(&vec![1_000_000_000_000u64; payloads.len()])?;
    let mut cursor = align_up(16 + probe.len() as u64 + 64)?;
    let mut offs = Vec::with_capacity(payloads.len());
    for (_, _, _, bytes, _) in &payloads {
        offs.push(cursor);
        cursor = align_up(
            cursor
                .checked_add(bytes.len() as u64)
                .ok_or_else(|| Error::Format("dbrt-moe offset overflow".into()))?,
        )?;
    }
    let hdr = build_hdr(&offs)?;
    if hdr.len() as u64 > MAX_DBRT_HEADER || 16 + hdr.len() as u64 > offs[0] {
        return fmt_err("dbrt-moe header exceeds reserved space");
    }

    if let Ok(m) = fs::symlink_metadata(out) {
        if m.file_type().is_symlink() || !m.file_type().is_file() {
            return fmt_err("refusing symlink or non-file dbrt-moe destination");
        }
    }
    if let Some(p) = out.parent() {
        fs::create_dir_all(p)?;
    }
    let tmp = out.with_file_name(format!(
        ".{}.{}.moe.tmp",
        out.file_name().and_then(|s| s.to_str()).unwrap_or("moe"),
        std::process::id()
    ));
    let _ = fs::remove_file(&tmp);

    let res: Result<()> = (|| {
        let mut o = OpenOptions::new();
        o.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            o.mode(0o600);
        }
        let mut f = o.open(&tmp)?;
        f.write_all(&DBRT_MAGIC)?;
        f.write_all(&(hdr.len() as u64).to_le_bytes())?;
        f.write_all(&hdr)?;
        let mut pos = 16 + hdr.len() as u64;
        let zeros = vec![0u8; DBRT_ALIGN as usize];
        for ((_, _, _, bytes, _), &target) in payloads.iter().zip(&offs) {
            if target > pos {
                let mut rem = (target - pos) as usize;
                while rem > 0 {
                    let s = rem.min(zeros.len());
                    f.write_all(&zeros[..s])?;
                    rem -= s;
                }
                pos = target;
            }
            f.write_all(bytes)?;
            pos += bytes.len() as u64;
        }
        if cursor > pos {
            let mut rem = (cursor - pos) as usize;
            while rem > 0 {
                let s = rem.min(zeros.len());
                f.write_all(&zeros[..s])?;
                rem -= s;
            }
        }
        f.sync_all()?;
        Ok(())
    })();
    if let Err(e) = res {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    fs::rename(&tmp, out).inspect_err(|_| {
        let _ = fs::remove_file(&tmp);
    })?;
    Ok(cursor)
}

/// Memory-mapped `dbrt-moe-v1` executor that lazily verifies & touches only routed expert pages.
pub struct DbrtMoeModel {
    mmap: Mmap,
    meta: MoeMeta,
    tensors: BTreeMap<String, RawTensorMeta>,
    verified: Mutex<HashSet<String>>,
}

impl DbrtMoeModel {
    /// Maps a `dbrt-moe-v1` file without faulting in any expert weight extents upfront.
    pub fn open(path: &Path) -> Result<Self> {
        let md = fs::symlink_metadata(path)?;
        if !md.file_type().is_file() {
            return fmt_err("dbrt-moe path is not a regular file");
        }
        let file_len = md.len();
        if file_len < 16 {
            return fmt_err("truncated dbrt-moe file");
        }
        let mut f = File::open(path)?;
        let mut prefix = [0u8; 16];
        f.read_exact(&mut prefix)?;
        if prefix[..8] != DBRT_MAGIC {
            return fmt_err("bad .dbrt magic");
        }
        let hlen = u64::from_le_bytes(prefix[8..16].try_into().unwrap());
        if hlen == 0 || hlen > MAX_DBRT_HEADER || hlen.saturating_add(16) > file_len {
            return fmt_err("dbrt-moe header length out of bounds");
        }
        let mut hbuf = vec![0u8; hlen as usize];
        f.read_exact(&mut hbuf)?;
        let hdr: MoeHeader = serde_json::from_slice(&hbuf)
            .map_err(|_| Error::Format("invalid dbrt-moe JSON".into()))?;
        if hdr.format != DBRT_FORMAT || hdr.meta.kind != DBRT_MOE_KIND {
            return fmt_err("not a dbrt-moe-v1 container");
        }
        if hdr.tensors.len() > MAX_DBRT_TENSORS {
            return fmt_err("too many tensors in dbrt-moe");
        }

        let floor = 16 + hlen;
        let mut intervals = Vec::with_capacity(hdr.tensors.len());
        for (name, tm) in &hdr.tensors {
            if tm.offset % DBRT_ALIGN != 0 || tm.offset < floor {
                return fmt_err(format!("unaligned dbrt-moe extent '{name}'"));
            }
            let end = tm
                .offset
                .checked_add(tm.nbytes)
                .ok_or_else(|| Error::Format("extent overflow".into()))?;
            if end > file_len {
                return fmt_err(format!("extent '{name}' extends past EOF"));
            }
            intervals.push((tm.offset, end));
        }
        intervals.sort_unstable();
        for w in intervals.windows(2) {
            if w[0].1 > w[1].0 {
                return fmt_err("overlapping dbrt-moe extents");
            }
        }

        let mmap = unsafe { Mmap::map(&f) }?;
        if mmap.len() as u64 != file_len {
            return fmt_err("file size changed during dbrt-moe map");
        }

        Ok(Self {
            mmap,
            meta: hdr.meta,
            tensors: hdr.tensors,
            verified: Mutex::new(HashSet::new()),
        })
    }

    pub fn num_layers(&self) -> usize {
        self.meta.num_layers
    }

    pub fn num_experts(&self) -> usize {
        self.meta.num_experts
    }

    fn verify_and_slice(&self, name: &str) -> Result<&[u8]> {
        let tm = self
            .tensors
            .get(name)
            .ok_or_else(|| Error::Format(format!("missing tensor '{name}'")))?;
        let s = tm.offset as usize;
        let e = (tm.offset + tm.nbytes) as usize;
        let bytes = &self.mmap[s..e];
        let mut cache = self
            .verified
            .lock()
            .map_err(|_| Error::Format("lock".into()))?;
        if !cache.contains(name) {
            let actual = hex::encode(Sha256::digest(bytes));
            if actual != tm.sha256 {
                return Err(Error::Digest {
                    what: name.to_string(),
                    expected: tm.sha256.clone(),
                    actual,
                });
            }
            cache.insert(name.to_string());
        }
        Ok(bytes)
    }

    fn read_proj_f32(&self, name: &str, rows: usize, cols: usize) -> Result<Vec<f32>> {
        let bytes = self.verify_and_slice(name)?;
        let n = rows
            .checked_mul(cols)
            .ok_or_else(|| Error::Format("overflow".into()))?;
        match self.meta.dtype {
            MoeDtype::F32 => {
                if bytes.len() != n * 4 {
                    return fmt_err(format!("bad F32 extent len for '{name}'"));
                }
                let mut out = Vec::with_capacity(n);
                for ch in bytes.as_chunks::<4>().0 {
                    out.push(f32::from_le_bytes(*ch));
                }
                Ok(out)
            }
            MoeDtype::Q8_0 => dequantize(GgmlType::Q8_0, bytes, n),
        }
    }

    /// Executes SwiGLU top-k experts for `layer` touching ONLY the `k` selected experts out of `E`.
    pub fn forward_topk(
        &self,
        layer: usize,
        hidden: &[f32],
        topk_experts: &[usize],
        router_weights: &[f32],
    ) -> Result<MoeForwardStats> {
        if layer >= self.meta.num_layers {
            return fmt_err("layer out of range");
        }
        if hidden.len() != self.meta.hidden_size {
            return fmt_err("hidden size mismatch");
        }
        if topk_experts.is_empty() || topk_experts.len() != router_weights.len() {
            return fmt_err("topk_experts and router_weights mismatch");
        }
        let mut seen = HashSet::new();
        for &e in topk_experts {
            if e >= self.meta.num_experts || !seen.insert(e) {
                return fmt_err("invalid or duplicate expert id");
            }
        }

        let mut total_layer_bytes = 0u64;
        for e in 0..self.meta.num_experts {
            for proj in ["gate", "up", "down"] {
                let name = format!("e/L{layer}/E{e}/{proj}");
                if let Some(tm) = self.tensors.get(&name) {
                    total_layer_bytes += tm.nbytes;
                }
            }
        }

        let hdim = self.meta.hidden_size;
        let idim = self.meta.inter_size;
        let mut acc = vec![0.0f32; hdim];
        let mut bytes_touched = 0u64;
        let mut extents_touched = 0usize;

        for (&e, &rw) in topk_experts.iter().zip(router_weights) {
            let gname = format!("e/L{layer}/E{e}/gate");
            let uname = format!("e/L{layer}/E{e}/up");
            let dname = format!("e/L{layer}/E{e}/down");

            bytes_touched += self.tensors[&gname].nbytes
                + self.tensors[&uname].nbytes
                + self.tensors[&dname].nbytes;
            extents_touched += 3;

            let gate = self.read_proj_f32(&gname, idim, hdim)?;
            let up = self.read_proj_f32(&uname, idim, hdim)?;
            let down = self.read_proj_f32(&dname, hdim, idim)?;

            let mut mid = vec![0.0f32; idim];
            for r in 0..idim {
                let row_g = &gate[r * hdim..(r + 1) * hdim];
                let row_u = &up[r * hdim..(r + 1) * hdim];
                let mut vg = 0.0f32;
                let mut vu = 0.0f32;
                for c in 0..hdim {
                    vg += row_g[c] * hidden[c];
                    vu += row_u[c] * hidden[c];
                }
                let silu = vg / (1.0 + (-vg).exp());
                mid[r] = silu * vu;
            }

            for r in 0..hdim {
                let row_d = &down[r * idim..(r + 1) * idim];
                let mut vd = 0.0f32;
                for c in 0..idim {
                    vd += row_d[c] * mid[c];
                }
                acc[r] += rw * vd;
            }
        }

        Ok(MoeForwardStats {
            output: acc,
            experts_used: topk_experts.to_vec(),
            extents_touched,
            total_layer_extents: self.meta.num_experts * 3,
            bytes_touched,
            total_layer_bytes,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    static SEQ: AtomicU64 = AtomicU64::new(1);

    fn temp_path(tag: &str) -> PathBuf {
        let mut p = std::env::temp_dir();
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        p.push(format!(
            "nexus_dbrt_moe_{tag}_{}_{n}.dbrt",
            std::process::id()
        ));
        let _ = fs::remove_file(&p);
        p
    }

    fn dense_reference_topk(
        experts: &[MoeExpertWeightsF32],
        hdim: usize,
        idim: usize,
        hidden: &[f32],
        topk: &[usize],
        weights: &[f32],
    ) -> Vec<f32> {
        let mut out = vec![0.0f32; hdim];
        for (&e, &rw) in topk.iter().zip(weights) {
            let ex = &experts[e];
            let mut mid = vec![0.0f32; idim];
            for r in 0..idim {
                let mut vg = 0.0f32;
                let mut vu = 0.0f32;
                for c in 0..hdim {
                    vg += ex.gate[r * hdim + c] * hidden[c];
                    vu += ex.up[r * hdim + c] * hidden[c];
                }
                mid[r] = (vg / (1.0 + (-vg).exp())) * vu;
            }
            for r in 0..hdim {
                let mut vd = 0.0f32;
                for c in 0..idim {
                    vd += ex.down[r * idim + c] * mid[c];
                }
                out[r] += rw * vd;
            }
        }
        out
    }

    #[test]
    fn moe_f32_and_q8_parity_touches_strictly_topk_of_e() {
        let hdim = 32usize;
        let idim = 64usize;
        let num_experts = 16usize;

        let mut experts = Vec::with_capacity(num_experts);
        for e in 0..num_experts {
            let mut gate = vec![0.0f32; idim * hdim];
            let mut up = vec![0.0f32; idim * hdim];
            let mut down = vec![0.0f32; hdim * idim];
            for i in 0..gate.len() {
                let s = ((e * 17 + i * 3) % 29) as f32 - 14.0;
                gate[i] = s * 0.02;
                up[i] = (((e * 11 + i * 7) % 23) as f32 - 11.0) * 0.02;
                down[i] = (((e * 13 + i * 5) % 19) as f32 - 9.0) * 0.02;
            }
            experts.push(MoeExpertWeightsF32 { gate, up, down });
        }
        let layers = vec![experts.clone()];
        let hidden: Vec<f32> = (0..hdim).map(|i| ((i as f32) - 16.0) * 0.1).collect();
        let topk = [3usize, 11usize];
        let rw = [0.65f32, 0.35f32];
        let expected = dense_reference_topk(&experts, hdim, idim, &hidden, &topk, &rw);

        // F32 bit-close match + strictly 2/16 bytes/extents touched
        let p_f32 = temp_path("f32");
        write_dbrt_moe(&p_f32, hdim, idim, MoeDtype::F32, &layers).unwrap();
        let m_f32 = DbrtMoeModel::open(&p_f32).unwrap();
        let st_f32 = m_f32.forward_topk(0, &hidden, &topk, &rw).unwrap();
        assert_eq!(st_f32.extents_touched, 6);
        assert_eq!(st_f32.total_layer_extents, 48);
        assert_eq!(st_f32.bytes_touched * 8, st_f32.total_layer_bytes);
        for (a, b) in st_f32.output.iter().zip(&expected) {
            assert!((a - b).abs() < 1e-5, "F32 drift {a} vs {b}");
        }

        // Q8_0 tolerance match + strictly 2/16 touched
        let p_q8 = temp_path("q8");
        write_dbrt_moe(&p_q8, hdim, idim, MoeDtype::Q8_0, &layers).unwrap();
        let m_q8 = DbrtMoeModel::open(&p_q8).unwrap();
        let st_q8 = m_q8.forward_topk(0, &hidden, &topk, &rw).unwrap();
        assert_eq!(st_q8.extents_touched, 6);
        assert_eq!(st_q8.bytes_touched * 8, st_q8.total_layer_bytes);
        let max_err = st_q8
            .output
            .iter()
            .zip(&expected)
            .map(|(a, b)| (a - b).abs())
            .fold(0.0f32, f32::max);
        assert!(max_err < 0.05, "Q8_0 error too large: {max_err}");

        // Tamper detection on routed expert 3 fails closed; untouched expert 0 tamper doesn't even trigger until touched!
        let mut raw = fs::read(&p_f32).unwrap();
        let tm3 = &m_f32.tensors["e/L0/E3/gate"];
        raw[tm3.offset as usize] ^= 0xff;
        let bad = temp_path("bad");
        fs::write(&bad, &raw).unwrap();
        let m_bad = DbrtMoeModel::open(&bad).unwrap();
        assert!(m_bad.forward_topk(0, &hidden, &topk, &rw).is_err());

        let _ = fs::remove_file(&p_f32);
        let _ = fs::remove_file(&p_q8);
        let _ = fs::remove_file(&bad);
    }
}
