// =============================================================================
// File: crates/nexus-share/src/tensors.rs
// Purpose: read tensor names, shapes and metadata from the headers of safetensors (incl. `.nxu`) and GGUF files,
//          without reading weights (plan rows CSH-5 and CSH-7). Used to describe LoRA adapters (which layers they
//          change, with which in/out sizes) and base models (which layers exist, with which sizes), and to map HF
//          and GGUF layer names to one naming so an HF adapter can be compared with a GGUF base and the reverse.
// Inputs / trust boundaries: model and adapter files from the person's disk or downloaded from peers (UNTRUSTED
//          bytes). Outputs: [`Header`] (tensor table + metadata).
// Security controls:
//   - CWE-400 / CWE-789: safetensors header at most 64 MiB; GGUF counts capped (keys 65,536, tensors 1,000,000,
//     array items 10,000,000, strings 1 MiB, dims 1..=4); big arrays (tokenizer vocabularies) are skipped by
//     reading, never stored; values are read with explicit lengths through a bounded reader.
//   - CWE-190: every size computation uses checked arithmetic.
//   - CWE-502: only header metadata is parsed; no weight bytes are interpreted and nothing is executed.
// Dependencies: serde_json (safetensors header).
// =============================================================================

//! Header-only readers for safetensors / `.nxu` and GGUF, plus HF <-> GGUF layer-name mapping.

use std::collections::BTreeMap;
use std::io::{BufReader, Read};
use std::path::Path;

/// One tensor's shape, as the file states it (safetensors: `[rows, cols]` = `[out, in]`; GGUF: `ne` = `[in, out]`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TensorInfo {
    pub dtype: String,
    pub shape: Vec<u64>,
}

/// A file's tensor table and text/number metadata.
#[derive(Debug, Clone, Default)]
pub struct Header {
    pub format: &'static str,
    pub tensors: BTreeMap<String, TensorInfo>,
    /// Text metadata (safetensors `__metadata__`; GGUF string, integer and bool keys as text).
    pub meta: BTreeMap<String, String>,
    /// GGUF string arrays that matter for lineage (e.g. `general.tags`), first 64 items.
    pub lists: BTreeMap<String, Vec<String>>,
}

/// Largest safetensors header read.
pub const MAX_ST_HEADER: u64 = 64 << 20;

/// Reads a safetensors (or `.nxu`) header.
///
/// # Errors
/// `read_failed`, `bad_safetensors`.
pub fn read_safetensors(path: &Path) -> Result<Header, String> {
    let mut f = std::fs::File::open(path).map_err(|_| "read_failed")?;
    let mut n = [0u8; 8];
    f.read_exact(&mut n).map_err(|_| "bad_safetensors")?;
    let n = u64::from_le_bytes(n);
    // SECURITY: header size capped before allocation (CWE-789).
    if n == 0 || n > MAX_ST_HEADER {
        return Err("bad_safetensors".into());
    }
    let mut h = vec![0u8; n as usize];
    f.read_exact(&mut h).map_err(|_| "bad_safetensors")?;
    let v: serde_json::Value = serde_json::from_slice(&h).map_err(|_| "bad_safetensors")?;
    let obj = v.as_object().ok_or("bad_safetensors")?;
    let mut out = Header {
        format: "safetensors",
        ..Default::default()
    };
    for (k, t) in obj {
        if k == "__metadata__" {
            if let Some(m) = t.as_object() {
                for (mk, mv) in m.iter().take(4096) {
                    if let Some(s) = mv.as_str() {
                        out.meta.insert(mk.clone(), s.to_string());
                    }
                }
            }
            continue;
        }
        let dtype = t["dtype"].as_str().ok_or("bad_safetensors")?.to_string();
        let shape: Vec<u64> = t["shape"]
            .as_array()
            .ok_or("bad_safetensors")?
            .iter()
            .map(|d| d.as_u64().ok_or("bad_safetensors"))
            .collect::<Result<_, _>>()?;
        if shape.len() > 8 || k.len() > 512 {
            return Err("bad_safetensors".into());
        }
        out.tensors.insert(k.clone(), TensorInfo { dtype, shape });
    }
    Ok(out)
}

struct Bounded<R: Read> {
    r: R,
}

impl<R: Read> Bounded<R> {
    fn bytes(&mut self, n: usize) -> Result<Vec<u8>, String> {
        let mut b = vec![0u8; n];
        self.r.read_exact(&mut b).map_err(|_| "bad_gguf")?;
        Ok(b)
    }
    fn u32(&mut self) -> Result<u32, String> {
        Ok(u32::from_le_bytes(self.bytes(4)?.try_into().unwrap()))
    }
    fn u64(&mut self) -> Result<u64, String> {
        Ok(u64::from_le_bytes(self.bytes(8)?.try_into().unwrap()))
    }
    fn skip(&mut self, n: u64) -> Result<(), String> {
        let got = std::io::copy(&mut (&mut self.r).take(n), &mut std::io::sink())
            .map_err(|_| "bad_gguf")?;
        if got != n {
            return Err("bad_gguf".into());
        }
        Ok(())
    }
    fn string(&mut self) -> Result<String, String> {
        let n = self.u64()?;
        // SECURITY: string length capped (CWE-789).
        if n > 1 << 20 {
            return Err("bad_gguf".into());
        }
        String::from_utf8(self.bytes(n as usize)?).map_err(|_| "bad_gguf".into())
    }
}

/// Byte size of a fixed-size GGUF value type, or `None` for string/array.
fn fixed_size(t: u32) -> Option<u64> {
    match t {
        0 | 1 | 7 => Some(1),
        2 | 3 => Some(2),
        4..=6 => Some(4),
        10..=12 => Some(8),
        _ => None,
    }
}

fn scalar_text(b: &mut Bounded<impl Read>, t: u32) -> Result<Option<String>, String> {
    Ok(match t {
        0 => Some(b.bytes(1)?[0].to_string()),
        1 => Some((b.bytes(1)?[0] as i8).to_string()),
        2 => Some(u16::from_le_bytes(b.bytes(2)?.try_into().unwrap()).to_string()),
        3 => Some(i16::from_le_bytes(b.bytes(2)?.try_into().unwrap()).to_string()),
        4 => Some(b.u32()?.to_string()),
        5 => Some((b.u32()? as i32).to_string()),
        6 => Some(f32::from_bits(b.u32()?).to_string()),
        7 => Some((b.bytes(1)?[0] != 0).to_string()),
        8 => Some(b.string()?),
        10 => Some(b.u64()?.to_string()),
        11 => Some((b.u64()? as i64).to_string()),
        12 => Some(f64::from_bits(b.u64()?).to_string()),
        _ => return Err("bad_gguf".into()),
    })
}

/// Reads a GGUF header (metadata + tensor infos), skipping large arrays.
///
/// # Errors
/// `read_failed`, `bad_gguf`.
pub fn read_gguf(path: &Path) -> Result<Header, String> {
    let f = std::fs::File::open(path).map_err(|_| "read_failed")?;
    let mut b = Bounded {
        r: BufReader::new(f),
    };
    if b.bytes(4)? != b"GGUF" {
        return Err("bad_gguf".into());
    }
    let ver = b.u32()?;
    if !(2..=3).contains(&ver) {
        return Err("bad_gguf".into());
    }
    let n_tensors = b.u64()?;
    let n_kv = b.u64()?;
    // SECURITY: counts capped before any loop (CWE-400).
    if n_tensors > 1_000_000 || n_kv > 65_536 {
        return Err("bad_gguf".into());
    }
    let mut out = Header {
        format: "gguf",
        ..Default::default()
    };
    for _ in 0..n_kv {
        let key = b.string()?;
        let t = b.u32()?;
        if t == 9 {
            let et = b.u32()?;
            let n = b.u64()?;
            if n > 10_000_000 {
                return Err("bad_gguf".into());
            }
            if et == 8 {
                let keep = key.starts_with("general.") && n <= 4096;
                let mut items = Vec::new();
                for _ in 0..n {
                    let s = b.string()?;
                    if keep && items.len() < 64 {
                        items.push(s);
                    }
                }
                if keep {
                    out.lists.insert(key, items);
                }
            } else if let Some(sz) = fixed_size(et) {
                b.skip(sz.checked_mul(n).ok_or("bad_gguf")?)?;
            } else {
                // Nested arrays are not used by any GGUF writer we accept.
                return Err("bad_gguf".into());
            }
        } else if let Some(v) = scalar_text(&mut b, t)? {
            if out.meta.len() < 4096 {
                out.meta.insert(key, v);
            }
        }
    }
    for _ in 0..n_tensors {
        let name = b.string()?;
        let nd = b.u32()?;
        if !(1..=4).contains(&nd) || name.len() > 512 {
            return Err("bad_gguf".into());
        }
        let mut shape = Vec::with_capacity(nd as usize);
        for _ in 0..nd {
            shape.push(b.u64()?);
        }
        let ty = b.u32()?;
        let _offset = b.u64()?;
        out.tensors.insert(
            name,
            TensorInfo {
                dtype: format!("ggml:{ty}"),
                shape,
            },
        );
    }
    Ok(out)
}

/// Adds the number of weights per stored type in `h` to `out`. Only matrices count: norms and biases stay unquantised
/// in every file.
pub fn count_types(h: &Header, out: &mut BTreeMap<String, u64>) {
    for t in h.tensors.values().filter(|t| t.shape.len() > 1) {
        // SECURITY: sizes in an untrusted header can be huge, so nothing here may overflow (CWE-190).
        let n = t.shape.iter().fold(1u64, |a, b| a.saturating_mul(*b));
        let e = out.entry(t.dtype.clone()).or_default();
        *e = e.saturating_add(n);
    }
}

/// The GGML tensor types that a model's weights can have, with their names (`ggml.h`; the same table as
/// `nexus_detect::gguf::ggml_type_name`).
const GGML_TYPES: [(u32, &str); 24] = [
    (0, "F32"),
    (1, "F16"),
    (2, "Q4_0"),
    (3, "Q4_1"),
    (6, "Q5_0"),
    (7, "Q5_1"),
    (8, "Q8_0"),
    (10, "Q2_K"),
    (11, "Q3_K"),
    (12, "Q4_K"),
    (13, "Q5_K"),
    (14, "Q6_K"),
    (16, "IQ2_XXS"),
    (17, "IQ2_XS"),
    (18, "IQ3_XXS"),
    (19, "IQ1_S"),
    (20, "IQ4_NL"),
    (21, "IQ3_S"),
    (22, "IQ2_S"),
    (23, "IQ4_XS"),
    (29, "IQ1_M"),
    (30, "BF16"),
    (34, "TQ1_0"),
    (35, "TQ2_0"),
];

/// The mixes whose name says more than the type of most weights: `general.file_type` (`llama_ftype` in `llama.h`), the
/// name people know, and the type that most weights must then have.
const GGUF_MIXES: [(u32, &str, &str); 11] = [
    (11, "Q3_K_S", "Q3_K"),
    (12, "Q3_K_M", "Q3_K"),
    (13, "Q3_K_L", "Q3_K"),
    (14, "Q4_K_S", "Q4_K"),
    (15, "Q4_K_M", "Q4_K"),
    (16, "Q5_K_S", "Q5_K"),
    (17, "Q5_K_M", "Q5_K"),
    (21, "Q2_K_S", "Q2_K"),
    (22, "IQ3_XS", "IQ3_S"),
    (27, "IQ3_M", "IQ3_S"),
    (29, "IQ2_M", "IQ2_S"),
];

/// The name of the way most weights are stored, from the counts of [`count_types`] and GGUF's `general.file_type`.
/// `None` for no weights and for types without a common name.
///
/// # Security
/// The file type is only a label in the file; it counts only when most weights really have the type it stands for
/// (CWE-345).
pub fn quant_name(types: &BTreeMap<String, u64>, file_type: Option<u32>) -> Option<String> {
    let (most, _) = types.iter().max_by_key(|(_, n)| **n)?;
    let Some(id) = most.strip_prefix("ggml:") else {
        // Safetensors names its types itself; other ones (`U8` of a packed model) say nothing useful.
        return matches!(most.as_str(), "F32" | "F16" | "BF16").then(|| most.clone());
    };
    let id: u32 = id.parse().ok()?;
    let name = GGML_TYPES.iter().find(|t| t.0 == id)?.1;
    let mix = GGUF_MIXES
        .iter()
        .find(|m| Some(m.0) == file_type && m.2 == name);
    Some(mix.map_or(name, |m| m.1).to_string())
}

/// The search tag of a stored type: `quant-q4-k-m` for `Q4_K_M` (CSH-34).
pub fn quant_tag(name: &str) -> String {
    format!("quant-{}", name.to_ascii_lowercase().replace('_', "-"))
}

/// True for a tag that says how a model is stored, right or wrong. Another tag that begins with `quant-` is the
/// publisher's own word.
pub fn is_quant_tag(tag: &str) -> bool {
    GGML_TYPES
        .iter()
        .map(|t| t.1)
        .chain(GGUF_MIXES.iter().map(|m| m.1))
        .any(|n| quant_tag(n) == tag)
}

/// Maps a layer weight name (without `.weight`) to one common naming, so HF and GGUF names compare.
///
/// HF `...layers.N.self_attn.q_proj` -> `blk.N.attn_q`; GGUF names stay as they are. Names that match neither
/// pattern are returned unchanged.
pub fn normalize_target(name: &str) -> String {
    let n = name.strip_prefix("base_model.model.").unwrap_or(name);
    if n.starts_with("blk.") {
        return n.to_string();
    }
    let parts: Vec<&str> = n.split('.').collect();
    if let Some(i) = parts.iter().position(|p| *p == "layers") {
        if let (Some(idx), Some(last)) = (parts.get(i + 1), parts.last()) {
            if idx.bytes().all(|c| c.is_ascii_digit()) && parts.len() >= i + 3 {
                let g = match *last {
                    "q_proj" => Some("attn_q"),
                    "k_proj" => Some("attn_k"),
                    "v_proj" => Some("attn_v"),
                    "o_proj" => Some("attn_output"),
                    "gate_proj" => Some("ffn_gate"),
                    "up_proj" => Some("ffn_up"),
                    "down_proj" => Some("ffn_down"),
                    "q_a_proj" => Some("attn_q_a"),
                    "q_b_proj" => Some("attn_q_b"),
                    "kv_a_proj_with_mqa" => Some("attn_kv_a_mqa"),
                    "kv_b_proj" => Some("attn_kv_b"),
                    _ => None,
                };
                if let Some(g) = g {
                    return format!("blk.{idx}.{g}");
                }
            }
        }
    }
    n.to_string()
}

/// `(in, out)` sizes of every 2-D layer weight of a base model header, by normalized name.
pub fn base_layer_shapes(h: &Header) -> BTreeMap<String, (u64, u64)> {
    let mut out = BTreeMap::new();
    for (name, t) in &h.tensors {
        let Some(stem) = name.strip_suffix(".weight") else {
            continue;
        };
        if t.shape.len() != 2 {
            continue;
        }
        let (i, o) = if h.format == "gguf" {
            (t.shape[0], t.shape[1])
        } else {
            (t.shape[1], t.shape[0])
        };
        out.insert(normalize_target(stem), (i, o));
    }
    out
}

#[cfg(test)]
pub(crate) mod testgguf {
    //! A tiny GGUF writer for tests (header only, no tensor data needed by the readers).

    pub fn s(out: &mut Vec<u8>, v: &str) {
        out.extend_from_slice(&(v.len() as u64).to_le_bytes());
        out.extend_from_slice(v.as_bytes());
    }

    /// kv: (key, value) as string or f32; tensors: (name, ne dims).
    pub fn gguf(
        kv_str: &[(&str, &str)],
        kv_f32: &[(&str, f32)],
        tensors: &[(&str, Vec<u64>)],
    ) -> Vec<u8> {
        gguf_u16(kv_str, kv_f32, &[], tensors)
    }

    /// The same with u16 keys, the type of `split.no` and `split.count` in real files.
    pub fn gguf_u16(
        kv_str: &[(&str, &str)],
        kv_f32: &[(&str, f32)],
        kv_u16: &[(&str, u16)],
        tensors: &[(&str, Vec<u64>)],
    ) -> Vec<u8> {
        let mut o = b"GGUF".to_vec();
        o.extend_from_slice(&3u32.to_le_bytes());
        o.extend_from_slice(&(tensors.len() as u64).to_le_bytes());
        let keys = kv_str.len() + kv_f32.len() + kv_u16.len() + 1;
        o.extend_from_slice(&(keys as u64).to_le_bytes());
        for (k, v) in kv_u16 {
            s(&mut o, k);
            o.extend_from_slice(&2u32.to_le_bytes());
            o.extend_from_slice(&v.to_le_bytes());
        }
        for (k, v) in kv_str {
            s(&mut o, k);
            o.extend_from_slice(&8u32.to_le_bytes());
            s(&mut o, v);
        }
        for (k, v) in kv_f32 {
            s(&mut o, k);
            o.extend_from_slice(&6u32.to_le_bytes());
            o.extend_from_slice(&v.to_bits().to_le_bytes());
        }
        // A big token array that the reader must skip.
        s(&mut o, "tokenizer.ggml.tokens");
        o.extend_from_slice(&9u32.to_le_bytes());
        o.extend_from_slice(&8u32.to_le_bytes());
        o.extend_from_slice(&3u64.to_le_bytes());
        for t in ["a", "b", "c"] {
            s(&mut o, t);
        }
        for (name, dims) in tensors {
            s(&mut o, name);
            o.extend_from_slice(&(dims.len() as u32).to_le_bytes());
            for d in dims {
                o.extend_from_slice(&d.to_le_bytes());
            }
            o.extend_from_slice(&1u32.to_le_bytes());
            o.extend_from_slice(&0u64.to_le_bytes());
        }
        o
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_hf_names() {
        assert_eq!(
            normalize_target("model.layers.3.self_attn.q_proj"),
            "blk.3.attn_q"
        );
        assert_eq!(
            normalize_target("base_model.model.model.layers.0.mlp.down_proj"),
            "blk.0.ffn_down"
        );
        assert_eq!(normalize_target("blk.7.attn_v"), "blk.7.attn_v");
        assert_eq!(normalize_target("fc1"), "fc1");
    }

    #[test]
    fn gguf_header_and_caps() {
        let d = std::env::temp_dir().join(format!("nxshare-gguf-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let p = d.join("m.gguf");
        std::fs::write(
            &p,
            testgguf::gguf(
                &[("general.architecture", "llama")],
                &[],
                &[
                    ("blk.0.attn_q.weight", vec![64, 64]),
                    ("token_embd.weight", vec![64, 100]),
                ],
            ),
        )
        .unwrap();
        let h = read_gguf(&p).unwrap();
        assert_eq!(h.meta["general.architecture"], "llama");
        assert_eq!(base_layer_shapes(&h)["blk.0.attn_q"], (64, 64));
        // Truncated file and absurd counts are refused.
        let bytes = std::fs::read(&p).unwrap();
        std::fs::write(&p, &bytes[..bytes.len() - 5]).unwrap();
        assert!(read_gguf(&p).is_err());
        let mut huge = b"GGUF".to_vec();
        huge.extend_from_slice(&3u32.to_le_bytes());
        huge.extend_from_slice(&u64::MAX.to_le_bytes());
        huge.extend_from_slice(&0u64.to_le_bytes());
        std::fs::write(&p, huge).unwrap();
        assert!(read_gguf(&p).is_err());
        std::fs::remove_dir_all(&d).ok();
    }

    #[test]
    fn safetensors_header_caps() {
        let d = std::env::temp_dir().join(format!("nxshare-st-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let p = d.join("x.safetensors");
        let mut b = (u64::MAX).to_le_bytes().to_vec();
        b.extend_from_slice(b"{}");
        std::fs::write(&p, b).unwrap();
        assert!(read_safetensors(&p).is_err());
        std::fs::remove_dir_all(&d).ok();
    }

    /// CSH-34: the name comes from the weights; the file's own label only refines it.
    #[test]
    fn a_quant_is_named_after_most_of_the_weights() {
        let t = |v: &[(&str, u64)]| -> BTreeMap<String, u64> {
            v.iter().map(|(k, n)| (k.to_string(), *n)).collect()
        };
        let q4 = t(&[("ggml:12", 900), ("ggml:14", 100), ("ggml:0", 5)]);
        let name = |ty: &BTreeMap<String, u64>, f| quant_name(ty, f).unwrap_or_default();
        assert_eq!(name(&q4, Some(15)), "Q4_K_M");
        assert_eq!(name(&q4, None), "Q4_K");
        // A file that calls itself Q8_0 or Q5_K_M is still named after its weights.
        assert_eq!(name(&q4, Some(7)), "Q4_K");
        assert_eq!(name(&q4, Some(17)), "Q4_K");
        assert_eq!(name(&t(&[("ggml:8", 9)]), Some(7)), "Q8_0");
        assert_eq!(name(&t(&[("BF16", 9), ("F32", 1)]), None), "BF16");
        for none in [
            t(&[]),
            t(&[("U8", 1)]),
            t(&[("ggml:99", 1)]),
            t(&[("ggml:x", 1)]),
        ] {
            assert_eq!(quant_name(&none, Some(15)), None);
        }
        assert_eq!(quant_tag("Q4_K_M"), "quant-q4-k-m");
        assert!(is_quant_tag("quant-q4-k-m") && is_quant_tag("quant-bf16"));
        assert!(!is_quant_tag("quant-aware") && !is_quant_tag("q4-k-m"));
        // Every tag is one the manifest takes.
        assert!(GGML_TYPES
            .iter()
            .all(|t| crate::manifest::slug_ok(&quant_tag(t.1), 32)));
        let mut h = Header::default();
        let huge = TensorInfo {
            dtype: "F16".into(),
            shape: vec![u64::MAX, u64::MAX],
        };
        h.tensors.insert("a".into(), huge.clone());
        h.tensors.insert("b".into(), huge);
        h.tensors.insert(
            "norm".into(),
            TensorInfo {
                dtype: "F32".into(),
                shape: vec![7],
            },
        );
        let mut out = BTreeMap::new();
        count_types(&h, &mut out);
        assert_eq!(out, t(&[("F16", u64::MAX)]));
    }
}
