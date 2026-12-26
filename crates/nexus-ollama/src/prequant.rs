// =============================================================================
// Security references in this file: CWE-20, CWE-754, CWE-125, CWE-129, CWE-190, CWE-400 (cited in the comments below).
//
// File: crates/nexus-ollama/src/prequant.rs
// Purpose: NFL-4 pre-quantised Hugging Face checkpoints. Recognises the tensor groups of four common
//          formats and presents each group as one logical FP32 `<prefix>.weight` tensor, decoded at load:
//            * GPTQ (AutoGPTQ / optimum "exllama" layout): `qweight` I32 [in*b/32, out], `qzeros` I32
//              [groups, out*b/32], `scales` [groups, out], optional `g_idx` I32 [in];
//              w[o][i] = scales[g][o] * (q - z), z = (stored + 1) & mask for checkpoint format "gptq" (v1).
//            * AWQ (AutoAWQ GEMM): `qweight` I32 [in, out/8] and `qzeros` I32 [in/group, out/8] with AWQ's
//              nibble order [0, 2, 4, 6, 1, 3, 5, 7], `scales` [in/group, out]; w = (q - z) * s.
//            * MLX affine: `weight` U32 [out, in*b/32] (low bits first), `scales` / `biases` [out, in/group];
//              w = s * q + b.
//            * FP8 (DeepSeek V3, Qwen3-FP8, compressed-tensors): `weight` F8_E4M3 / F8_E5M2 with a block
//              `weight_scale_inv` [ceil(out/bo), ceil(in/bi)] or a per-tensor / per-row `weight_scale`;
//              w = fp8 * scale.
//          The compiler and the direct loader then encode the FP32 weights with their policy (Q8_0 by default),
//          exactly as for a BF16 checkpoint. bitsandbytes and EXL2 are refused by name.
// Inputs:  tensor descriptors and `config.json` of a [`crate::safetensors::SafetensorsModel`] (untrusted files).
// Outputs: rewritten descriptor list (logical tensors with dtype [`DEQUANT_DTYPE`]) and decode plans.
// Security controls:
//   - CWE-20 / CWE-754: allow-listed methods, bit widths and component dtypes; every shape relation is checked
//     (packed widths, group counts, scale block grid) before any decode; unknown layouts are refused by name.
//   - CWE-125 / CWE-129: `g_idx` entries are range-checked; all index arithmetic stays inside checked shapes.
//   - CWE-190 / CWE-400: element counts are overflow-checked and capped at [`MAX_DEQUANT_ELEMS`] per tensor.
// Dependencies: none beyond the crate (formats transcribed from the MIT / Apache-2.0 reference packers:
//   AutoGPTQ `qlinear_cuda_old`, AutoAWQ `gemm` packer, MLX `quantize`, DeepSeek-V3 `weight_dequant`).
// =============================================================================

use crate::error::{Error, Result};
use crate::safetensors::{SafetensorsModel, SafetensorsTensorInfo};
use std::collections::{BTreeMap, HashMap};

/// Dtype label of a logical tensor that is decoded from a pre-quantised group (never a file dtype).
pub const DEQUANT_DTYPE: &str = "NEXUS_DEQUANT";
/// Largest decoded tensor (2^34 weights = 64 GiB of FP32): refuses absurd shapes before allocating (CWE-400).
pub const MAX_DEQUANT_ELEMS: usize = 1 << 34;

/// How one logical weight is decoded.
#[derive(Debug, Clone)]
pub enum DequantPlan {
    /// GPTQ int-b with group scales and zeros.
    Gptq {
        qweight: SafetensorsTensorInfo,
        qzeros: SafetensorsTensorInfo,
        scales: SafetensorsTensorInfo,
        g_idx: Option<SafetensorsTensorInfo>,
        bits: usize,
        group: usize,
        zero_plus_one: bool,
    },
    /// AWQ GEMM int4.
    Awq {
        qweight: SafetensorsTensorInfo,
        qzeros: SafetensorsTensorInfo,
        scales: SafetensorsTensorInfo,
        group: usize,
    },
    /// MLX affine b-bit.
    Mlx {
        weight: SafetensorsTensorInfo,
        scales: SafetensorsTensorInfo,
        biases: SafetensorsTensorInfo,
        bits: usize,
        group: usize,
    },
    /// FP8 with a block scale grid `(rows per block, cols per block)` or a per-tensor / per-row scale.
    Fp8 {
        weight: SafetensorsTensorInfo,
        scale: SafetensorsTensorInfo,
        block: Option<(usize, usize)>,
    },
    /// NFL-7: a full-precision matrix that an ONNX export stored as `[in, out]`; not a quantised format.
    Transposed { stored: SafetensorsTensorInfo },
}

impl DequantPlan {
    /// Short format name for reports.
    pub fn method(&self) -> &'static str {
        match self {
            Self::Gptq { .. } => "gptq",
            Self::Awq { .. } => "awq",
            Self::Mlx { .. } => "mlx",
            Self::Fp8 { .. } => "fp8",
            Self::Transposed { .. } => "onnx",
        }
    }
}

fn unsupported<T>(msg: impl Into<String>) -> Result<T> {
    Err(Error::Unsupported(msg.into()))
}

fn checked_elems(out: usize, inp: usize, name: &str) -> Result<usize> {
    match out.checked_mul(inp) {
        Some(n) if n > 0 && n <= MAX_DEQUANT_ELEMS => Ok(n),
        _ => unsupported(format!(
            "pre-quantised tensor '{name}' has an unsupported size"
        )),
    }
}

/// The quantisation settings from `config.json`: `quantization_config` (transformers) or `quantization` (MLX).
fn quant_config(st: &SafetensorsModel) -> Option<&serde_json::Map<String, serde_json::Value>> {
    let cfg = st.config_json.as_ref()?.as_object()?;
    cfg.get("quantization_config")
        .or_else(|| cfg.get("quantization"))
        .and_then(|v| v.as_object())
}

fn cfg_usize(q: Option<&serde_json::Map<String, serde_json::Value>>, key: &str) -> Option<usize> {
    q?.get(key)?.as_u64().and_then(|v| usize::try_from(v).ok())
}

/// NFL-4: rewrites `st.tensors` so every pre-quantised group is one logical `<prefix>.weight` FP32 tensor with
/// dtype [`DEQUANT_DTYPE`], and returns the decode plans by logical name. A checkpoint without quantised groups is
/// left unchanged (empty map).
///
/// # Errors
/// A bitsandbytes / EXL2 checkpoint, a GPTQ / AWQ group without a matching `config.json`, an unsupported bit width,
/// or any shape that does not fit its format.
pub fn normalize(st: &mut SafetensorsModel) -> Result<HashMap<String, DequantPlan>> {
    let names: BTreeMap<String, usize> = st
        .tensors
        .iter()
        .enumerate()
        .map(|(i, t)| (t.name.clone(), i))
        .collect();
    let q = quant_config(st);
    let method = q
        .and_then(|q| q.get("quant_method"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    // SECURITY: formats whose layout is not implemented are refused by name rather than mis-decoded (CWE-754).
    if method == "bitsandbytes"
        || names
            .keys()
            .any(|n| n.ends_with(".absmax") || n.contains("quant_state"))
    {
        return unsupported("bitsandbytes (NF4 / int8) checkpoints are not supported; use a GGUF or a BF16 checkpoint");
    }
    if method == "exl2"
        || method == "exl3"
        || names
            .keys()
            .any(|n| n.ends_with(".q_perm") || n.ends_with(".q_groups"))
    {
        return unsupported("EXL2 / EXL3 checkpoints are not supported (NFL-8)");
    }
    let info = |n: &str| names.get(n).map(|&i| st.tensors[i].clone());
    let mut plans: HashMap<String, DequantPlan> = HashMap::new();
    let mut consumed: Vec<String> = Vec::new();
    let mut logical: Vec<(usize, SafetensorsTensorInfo)> = Vec::new();

    for (name, &idx) in &names {
        let t = &st.tensors[idx];
        // ---- GPTQ / AWQ ----
        if let Some(prefix) = name.strip_suffix(".qweight") {
            let (Some(qz), Some(sc)) = (
                info(&format!("{prefix}.qzeros")),
                info(&format!("{prefix}.scales")),
            ) else {
                return unsupported(format!("'{name}' has no qzeros / scales beside it"));
            };
            let bits = cfg_usize(q, "bits").unwrap_or(4);
            let group_cfg = q
                .and_then(|q| q.get("group_size"))
                .and_then(|v| v.as_i64())
                .unwrap_or(128);
            if t.dtype != "I32"
                || qz.dtype != "I32"
                || t.shape.len() != 2
                || qz.shape.len() != 2
                || sc.shape.len() != 2
            {
                return unsupported(format!("'{name}': packed tensors must be 2-D I32"));
            }
            let (plan, out, inp) = match method.as_str() {
                "gptq" => {
                    // SECURITY: only widths that tile a 32-bit word (CWE-20).
                    if !matches!(bits, 2 | 4 | 8) {
                        return unsupported(format!(
                            "GPTQ {bits}-bit is not supported (2, 4 or 8)"
                        ));
                    }
                    let per = 32 / bits;
                    let (inp, out) = (t.shape[0] * per, t.shape[1]);
                    let groups = sc.shape[0];
                    let group = if group_cfg <= 0 {
                        inp
                    } else {
                        group_cfg as usize
                    };
                    let g_idx = info(&format!("{prefix}.g_idx"));
                    if sc.shape[1] != out
                        || qz.shape != [groups, out / per]
                        || out % per != 0
                        || groups == 0
                    {
                        return unsupported(format!("'{name}': GPTQ shapes do not agree"));
                    }
                    if g_idx.is_none() && groups != inp.div_ceil(group) {
                        return unsupported(format!(
                            "'{name}': GPTQ group count does not match group_size"
                        ));
                    }
                    if let Some(g) = &g_idx {
                        if g.dtype != "I32" || g.shape != [inp] {
                            return unsupported(format!("'{name}': g_idx must be I32 [{inp}]"));
                        }
                        consumed.push(g.name.clone());
                    }
                    let fmt = q
                        .and_then(|q| q.get("checkpoint_format"))
                        .and_then(|v| v.as_str())
                        .unwrap_or("gptq");
                    let zero_plus_one = match fmt {
                        "gptq" => true,
                        "gptq_v2" => false,
                        other => {
                            return unsupported(format!(
                                "GPTQ checkpoint_format '{other}' is not supported"
                            ))
                        }
                    };
                    (
                        DequantPlan::Gptq {
                            qweight: t.clone(),
                            qzeros: qz.clone(),
                            scales: sc.clone(),
                            g_idx,
                            bits,
                            group,
                            zero_plus_one,
                        },
                        out,
                        inp,
                    )
                }
                "awq" => {
                    let version = q
                        .and_then(|q| q.get("version"))
                        .and_then(|v| v.as_str())
                        .unwrap_or("gemm")
                        .to_ascii_lowercase();
                    if bits != 4 || version != "gemm" {
                        return unsupported(format!(
                            "AWQ {bits}-bit '{version}' is not supported (4-bit GEMM only)"
                        ));
                    }
                    let (inp, out) = (t.shape[0], t.shape[1] * 8);
                    if group_cfg <= 0 || inp % group_cfg as usize != 0 {
                        return unsupported(format!(
                            "'{name}': AWQ group_size must divide the input width"
                        ));
                    }
                    let group = group_cfg as usize;
                    if qz.shape != [inp / group, t.shape[1]] || sc.shape != [inp / group, out] {
                        return unsupported(format!("'{name}': AWQ shapes do not agree"));
                    }
                    (
                        DequantPlan::Awq {
                            qweight: t.clone(),
                            qzeros: qz.clone(),
                            scales: sc.clone(),
                            group,
                        },
                        out,
                        inp,
                    )
                }
                "" => {
                    return unsupported(format!(
                        "'{name}' is packed but config.json names no quant_method"
                    ))
                }
                other => {
                    return unsupported(format!(
                        "quant_method '{}' is not supported",
                        other.chars().take(24).collect::<String>()
                    ))
                }
            };
            checked_elems(out, inp, name)?;
            consumed.extend([name.clone(), qz.name.clone(), sc.name.clone()]);
            let lname = format!("{prefix}.weight");
            logical.push((idx, logical_info(&lname, out, inp)));
            plans.insert(lname, plan);
            continue;
        }
        let Some(prefix) = name.strip_suffix(".weight") else {
            continue;
        };
        // ---- MLX affine ----
        if t.dtype == "U32" {
            let (Some(sc), Some(bi)) = (
                info(&format!("{prefix}.scales")),
                info(&format!("{prefix}.biases")),
            ) else {
                return unsupported(format!("'{name}' is U32 without MLX scales / biases"));
            };
            let bits = cfg_usize(q, "bits").unwrap_or(4);
            let group = cfg_usize(q, "group_size").unwrap_or(64);
            if !matches!(bits, 2 | 4 | 8) || group == 0 {
                return unsupported(format!(
                    "MLX {bits}-bit (group {group}) is not supported (2, 4 or 8)"
                ));
            }
            if t.shape.len() != 2 || sc.shape.len() != 2 {
                return unsupported(format!("'{name}': MLX tensors must be 2-D"));
            }
            let (out, inp) = (t.shape[0], t.shape[1] * (32 / bits));
            if inp % group != 0 || sc.shape != [out, inp / group] || bi.shape != sc.shape {
                return unsupported(format!(
                    "'{name}': MLX shapes do not agree with bits {bits}, group {group}"
                ));
            }
            checked_elems(out, inp, name)?;
            consumed.extend([name.clone(), sc.name.clone(), bi.name.clone()]);
            logical.push((idx, logical_info(name, out, inp)));
            plans.insert(
                name.clone(),
                DequantPlan::Mlx {
                    weight: t.clone(),
                    scales: sc,
                    biases: bi,
                    bits,
                    group,
                },
            );
            continue;
        }
        // ---- FP8 ----
        if t.dtype == "F8_E4M3" || t.dtype == "F8_E5M2" {
            if t.shape.len() != 2 {
                return unsupported(format!("'{name}': FP8 weights must be 2-D"));
            }
            let (out, inp) = (t.shape[0], t.shape[1]);
            let (scale, block) = if let Some(s) = info(&format!("{prefix}.weight_scale_inv")) {
                let b = q
                    .and_then(|q| q.get("weight_block_size"))
                    .and_then(|v| v.as_array())
                    .and_then(|a| {
                        Some((a.first()?.as_u64()? as usize, a.get(1)?.as_u64()? as usize))
                    })
                    .unwrap_or((128, 128));
                if b.0 == 0 || b.1 == 0 || s.shape != [out.div_ceil(b.0), inp.div_ceil(b.1)] {
                    return unsupported(format!(
                        "'{name}': FP8 block scale grid does not match the weight"
                    ));
                }
                (s, Some(b))
            } else if let Some(s) = info(&format!("{prefix}.weight_scale")) {
                // Per tensor ([] or [1]) or per output row ([out] or [out, 1]).
                let n: usize = s.shape.iter().product();
                if n != 1 && n != out {
                    return unsupported(format!(
                        "'{name}': FP8 weight_scale must be per tensor or per row"
                    ));
                }
                (s, None)
            } else {
                return unsupported(format!("'{name}' is FP8 without a weight_scale(_inv)"));
            };
            checked_elems(out, inp, name)?;
            consumed.extend([name.clone(), scale.name.clone()]);
            // Activation scales of static FP8 schemes are not used by a weight-only decode.
            for extra in ["input_scale", "input_scale_inv"] {
                if names.contains_key(&format!("{prefix}.{extra}")) {
                    consumed.push(format!("{prefix}.{extra}"));
                }
            }
            logical.push((idx, logical_info(name, out, inp)));
            plans.insert(
                name.clone(),
                DequantPlan::Fp8 {
                    weight: t.clone(),
                    scale,
                    block,
                },
            );
        }
    }
    if plans.is_empty() {
        return Ok(plans);
    }
    // Rebuild the descriptor list in file order: logical tensors take the place of their packed weight, the
    // other components disappear.
    let consumed: std::collections::HashSet<String> = consumed.into_iter().collect();
    let by_idx: HashMap<usize, SafetensorsTensorInfo> = logical.into_iter().collect();
    let old = std::mem::take(&mut st.tensors);
    for (i, t) in old.into_iter().enumerate() {
        if let Some(l) = by_idx.get(&i) {
            st.tensors.push(l.clone());
        } else if !consumed.contains(&t.name) {
            st.tensors.push(t);
        }
    }
    Ok(plans)
}

fn logical_info(name: &str, out: usize, inp: usize) -> SafetensorsTensorInfo {
    SafetensorsTensorInfo {
        name: name.to_string(),
        dtype: DEQUANT_DTYPE.to_string(),
        shape: vec![out, inp],
        shard_idx: 0,
        abs_offset: 0,
        byte_len: 0,
        num_elements: out * inp,
    }
}

fn read_u32s(st: &SafetensorsModel, t: &SafetensorsTensorInfo) -> Result<Vec<u32>> {
    let raw = st.tensor_bytes(t)?;
    if raw.len() != t.num_elements * 4 {
        return Err(Error::Format(format!(
            "'{}' byte length does not match its shape",
            t.name
        )));
    }
    Ok(raw
        .as_chunks::<4>()
        .0
        .iter()
        .map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]]))
        .collect())
}

/// FP8 E4M3 (OCP "fn" variant: no infinities, S.1111.111 is NaN) to f32, exact.
pub fn f8_e4m3_to_f32(b: u8) -> f32 {
    let sign = if b & 0x80 != 0 { -1.0f32 } else { 1.0 };
    let exp = (b >> 3) & 0xF;
    let man = f32::from(b & 0x7);
    if exp == 0xF && b & 0x7 == 0x7 {
        return f32::NAN;
    }
    if exp == 0 {
        sign * man / 8.0 * 2f32.powi(-6)
    } else {
        sign * (1.0 + man / 8.0) * 2f32.powi(i32::from(exp) - 7)
    }
}

/// FP8 E5M2 to f32, exact (it is the top byte of an f16).
pub fn f8_e5m2_to_f32(b: u8) -> f32 {
    crate::quant::f16_to_f32(u16::from(b) << 8)
}

/// Decodes the logical tensor of `plan` to row-major FP32 `[out, in]`.
///
/// # Errors
/// A component whose bytes do not match its validated shape, or an out-of-range `g_idx` entry.
pub fn dequantize(st: &SafetensorsModel, plan: &DequantPlan) -> Result<Vec<f32>> {
    match plan {
        DequantPlan::Transposed { stored } => crate::onnx_weights::transpose(
            &st.read_tensor_f32_by_info(stored)?,
            stored.shape[0],
            stored.shape[1],
        ),
        DequantPlan::Gptq {
            qweight,
            qzeros,
            scales,
            g_idx,
            bits,
            group,
            zero_plus_one,
        } => {
            let (bits, per) = (*bits, 32 / *bits);
            let mask = (1u32 << bits) - 1;
            let (inp, out) = (qweight.shape[0] * per, qweight.shape[1]);
            let groups = scales.shape[0];
            let qw = read_u32s(st, qweight)?;
            let qz = read_u32s(st, qzeros)?;
            let sc = st.read_tensor_f32_by_info(scales)?;
            let gi: Vec<usize> = match g_idx {
                Some(g) => {
                    let v = read_u32s(st, g)?;
                    // SECURITY: every group index must name an existing group (CWE-129).
                    if v.iter().any(|&x| x as usize >= groups) {
                        return Err(Error::Format(format!(
                            "'{}' has a g_idx entry out of range",
                            g.name
                        )));
                    }
                    v.into_iter().map(|x| x as usize).collect()
                }
                None => (0..inp).map(|i| i / group).collect(),
            };
            let zp = |g: usize, o: usize| -> f32 {
                let raw = (qz[g * (out / per) + o / per] >> (bits * (o % per))) & mask;
                let z = if *zero_plus_one {
                    (raw + 1) & mask
                } else {
                    raw
                };
                z as f32
            };
            let mut w = vec![0.0f32; out * inp];
            for i in 0..inp {
                let g = gi[i];
                let (row, shift) = (i / per, bits * (i % per));
                for o in 0..out {
                    let qv = (qw[row * out + o] >> shift) & mask;
                    w[o * inp + i] = sc[g * out + o] * (qv as f32 - zp(g, o));
                }
            }
            Ok(w)
        }
        DequantPlan::Awq {
            qweight,
            qzeros,
            scales,
            group,
        } => {
            // Output column j of a packed word sits in nibble AWQ_REVERSE[j].
            const AWQ_REVERSE: [u32; 8] = [0, 4, 1, 5, 2, 6, 3, 7];
            let (inp, cols) = (qweight.shape[0], qweight.shape[1]);
            let out = cols * 8;
            let qw = read_u32s(st, qweight)?;
            let qz = read_u32s(st, qzeros)?;
            let sc = st.read_tensor_f32_by_info(scales)?;
            let mut w = vec![0.0f32; out * inp];
            for i in 0..inp {
                let g = i / group;
                for c in 0..cols {
                    let (word, zword) = (qw[i * cols + c], qz[g * cols + c]);
                    for (j, &nib) in AWQ_REVERSE.iter().enumerate() {
                        let o = c * 8 + j;
                        let qv = (word >> (4 * nib)) & 0xF;
                        let z = (zword >> (4 * nib)) & 0xF;
                        w[o * inp + i] = (qv as f32 - z as f32) * sc[g * out + o];
                    }
                }
            }
            Ok(w)
        }
        DequantPlan::Mlx {
            weight,
            scales,
            biases,
            bits,
            group,
        } => {
            let (bits, per) = (*bits, 32 / *bits);
            let mask = (1u32 << bits) - 1;
            let (out, words) = (weight.shape[0], weight.shape[1]);
            let inp = words * per;
            let qw = read_u32s(st, weight)?;
            let sc = st.read_tensor_f32_by_info(scales)?;
            let bi = st.read_tensor_f32_by_info(biases)?;
            let gpr = inp / group;
            let mut w = vec![0.0f32; out * inp];
            for o in 0..out {
                for i in 0..inp {
                    let qv = (qw[o * words + i / per] >> (bits * (i % per))) & mask;
                    let g = o * gpr + i / group;
                    w[o * inp + i] = sc[g] * qv as f32 + bi[g];
                }
            }
            Ok(w)
        }
        DequantPlan::Fp8 {
            weight,
            scale,
            block,
        } => {
            let (out, inp) = (weight.shape[0], weight.shape[1]);
            let raw = st.tensor_bytes(weight)?;
            if raw.len() != out * inp {
                return Err(Error::Format(format!(
                    "'{}' byte length does not match its shape",
                    weight.name
                )));
            }
            let s = st.read_tensor_f32_by_info(scale)?;
            let decode: fn(u8) -> f32 = if weight.dtype == "F8_E4M3" {
                f8_e4m3_to_f32
            } else {
                f8_e5m2_to_f32
            };
            let mut w = vec![0.0f32; out * inp];
            for o in 0..out {
                for i in 0..inp {
                    let k = match block {
                        Some((bo, bi)) => (o / bo) * inp.div_ceil(*bi) + i / bi,
                        None if s.len() == 1 => 0,
                        None => o,
                    };
                    w[o * inp + i] = decode(raw[o * inp + i]) * s[k];
                }
            }
            Ok(w)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fp8_e4m3_decodes_known_values() {
        assert_eq!(f8_e4m3_to_f32(0x00), 0.0);
        assert_eq!(f8_e4m3_to_f32(0x38), 1.0); // exp 7, man 0
        assert_eq!(f8_e4m3_to_f32(0xB8), -1.0);
        assert_eq!(f8_e4m3_to_f32(0x7E), 448.0); // largest finite
        assert_eq!(f8_e4m3_to_f32(0x01), 2f32.powi(-9)); // smallest subnormal
        assert!(f8_e4m3_to_f32(0x7F).is_nan());
        assert_eq!(f8_e5m2_to_f32(0x3C), 1.0);
        assert_eq!(f8_e5m2_to_f32(0x7B), 57344.0);
    }
}
