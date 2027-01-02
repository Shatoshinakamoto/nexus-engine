// =============================================================================
// File: crates/nexus-share/src/lora.rs
// Purpose: describe a LoRA adapter for sharing (plan row CSH-5): which base model it was trained on, the family
//          and architecture, which layers it changes with which in/out sizes (the "shape fingerprint"), rank and
//          alpha. The publisher's app fills this `compat` block from the adapter files, so readers can see at a
//          glance what an adapter is for and the fit grades (CSH-7) can compare it with the reader's own models.
//          Reads NEXUS `.nxu` updates, PEFT adapters (`adapter_model.safetensors` + `adapter_config.json`) and
//          GGUF LoRA adapters (`general.type = adapter`).
// Inputs / trust boundaries: adapter files (UNTRUSTED bytes, possibly downloaded); compat JSON from manifests
//          (UNTRUSTED). Outputs: a checked [`LoraCompat`].
// Security controls:
//   - CWE-20 / CWE-400: header-only reads through `tensors` (size caps); compat JSON strict (`deny_unknown_fields`)
//     with caps on targets (4,096) and text lengths.
//   - Honest labelling (OWASP LLM09 over-reliance): what is read from the file is the fact; the base model's name
//     and hash are only as good as the file's own metadata and are shown as "stated by the adapter". The runtime
//     still checks an `.nxu` signature and base hash on load (CSH-R3).
// Dependencies: serde/serde_json, sha2, crate::tensors.
// =============================================================================

//! LoRA adapter inspection and the manifest `compat` block for kind `lora`.

use std::collections::BTreeMap;
use std::path::Path;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::tensors::{normalize_target, read_gguf, read_safetensors};

/// Most targets one adapter may list.
pub const MAX_TARGETS: usize = 4_096;

/// The base model an adapter states it was trained on.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct BaseRef {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// SHA-256 of the exact base file (`.nxu` always states it; others only when the publisher adds it).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub family: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub architecture: Option<String>,
    /// Parameter count when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub params: Option<u64>,
}

/// One changed layer: normalized name and `(in, out)` sizes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Target {
    pub name: String,
    pub input: u64,
    pub output: u64,
}

/// A publisher-signed test result: "worked on this model" (sha256), with an optional score change in milli-points.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TestedOn {
    pub sha256: String,
    pub result: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bench: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub score_delta_milli: Option<i64>,
}

/// The `compat` block of a `lora` manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LoraCompat {
    /// `nxu`, `peft-safetensors` or `gguf-lora`.
    pub format: String,
    pub base: BaseRef,
    pub rank: u64,
    /// alpha x 1000 (integers only in signed manifests).
    pub alpha_milli: u64,
    pub targets: Vec<Target>,
    /// `sha256:` + hex of the sorted `name:in:out` lines.
    pub shape_fingerprint: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tested_on: Vec<TestedOn>,
}

/// The fingerprint of a target list (sorted, so file order does not matter).
pub fn shape_fingerprint(targets: &[Target]) -> String {
    let mut lines: Vec<String> = targets
        .iter()
        .map(|t| format!("{}:{}:{}\n", t.name, t.input, t.output))
        .collect();
    lines.sort();
    let mut h = Sha256::new();
    for l in lines {
        h.update(l.as_bytes());
    }
    format!("sha256:{}", hex::encode(h.finalize()))
}

fn text_ok(s: &str, max: usize) -> bool {
    !s.is_empty() && s.len() <= max && !s.chars().any(|c| c.is_control())
}

fn hex64(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// A family id from an architecture or model type, e.g. `Qwen2ForCausalLM` / `qwen2` -> `qwen2`.
pub fn family_of(arch: &str) -> String {
    let a = arch.trim();
    let base = a
        .strip_suffix("ForCausalLM")
        .or_else(|| a.strip_suffix("ForConditionalGeneration"))
        .or_else(|| a.strip_suffix("LMHeadModel"))
        .unwrap_or(a);
    base.chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '.' || *c == '_' || *c == '-')
        .collect::<String>()
        .to_ascii_lowercase()
}

impl LoraCompat {
    /// Checks the block's fields.
    ///
    /// # Errors
    /// `bad_compat`.
    pub fn check(&self) -> Result<(), String> {
        let ok = ["nxu", "peft-safetensors", "gguf-lora"].contains(&self.format.as_str())
            && (1..=4096).contains(&self.rank)
            && self.alpha_milli <= 1_000_000_000
            && !self.targets.is_empty()
            && self.targets.len() <= MAX_TARGETS
            && self
                .targets
                .iter()
                .all(|t| text_ok(&t.name, 200) && t.input > 0 && t.output > 0)
            && self.shape_fingerprint == shape_fingerprint(&self.targets)
            && self.base.name.as_deref().is_none_or(|n| text_ok(n, 200))
            && self.base.sha256.as_deref().is_none_or(hex64)
            && self.base.family.as_deref().is_none_or(|n| text_ok(n, 64))
            && self
                .base
                .architecture
                .as_deref()
                .is_none_or(|n| text_ok(n, 64))
            && self.tested_on.len() <= 64
            && self.tested_on.iter().all(|t| {
                hex64(&t.sha256)
                    && ["ok", "fail"].contains(&t.result.as_str())
                    && t.bench.as_deref().is_none_or(|b| text_ok(b, 64))
            });
        if ok {
            Ok(())
        } else {
            Err("bad_compat".into())
        }
    }
}

fn targets_from_pairs(
    a: &BTreeMap<String, Vec<u64>>,
    b: &BTreeMap<String, Vec<u64>>,
    gguf: bool,
) -> Result<(Vec<Target>, u64), String> {
    let mut targets = Vec::new();
    let mut rank = 0;
    for (stem, ashape) in a {
        let bshape = b.get(stem).ok_or("unpaired_lora_tensor")?;
        if ashape.len() != 2 || bshape.len() != 2 {
            return Err("bad_lora_shape".into());
        }
        // safetensors: A [rank, in], B [out, rank]. GGUF (ne order): a [in, rank], b [rank, out].
        let (r, input, output, rb) = if gguf {
            (ashape[1], ashape[0], bshape[1], bshape[0])
        } else {
            (ashape[0], ashape[1], bshape[0], bshape[1])
        };
        if r != rb || r == 0 {
            return Err("bad_lora_shape".into());
        }
        if rank != 0 && rank != r {
            return Err("mixed_rank".into());
        }
        rank = r;
        targets.push(Target {
            name: normalize_target(stem),
            input,
            output,
        });
        if targets.len() > MAX_TARGETS {
            return Err("too_many_targets".into());
        }
    }
    if b.keys().any(|k| !a.contains_key(k)) {
        return Err("unpaired_lora_tensor".into());
    }
    if targets.is_empty() {
        return Err("no_lora_tensors".into());
    }
    targets.sort_by(|x, y| x.name.cmp(&y.name));
    Ok((targets, rank))
}

fn split_st(
    tensors: &BTreeMap<String, crate::tensors::TensorInfo>,
) -> Result<(BTreeMap<String, Vec<u64>>, BTreeMap<String, Vec<u64>>), String> {
    let (mut a, mut b) = (BTreeMap::new(), BTreeMap::new());
    for (k, t) in tensors {
        let k2 = k.strip_prefix("base_model.model.").unwrap_or(k);
        if let Some(s) = k2.strip_suffix(".lora_A.weight") {
            a.insert(s.to_string(), t.shape.clone());
        } else if let Some(s) = k2.strip_suffix(".lora_B.weight") {
            b.insert(s.to_string(), t.shape.clone());
        } else {
            // Extra tensors (e.g. trained embeddings) are not plain LoRA: refuse rather than mis-describe.
            return Err("not_plain_lora".into());
        }
    }
    Ok((a, b))
}

/// Reads an adapter (a `.nxu` file, a `.gguf` LoRA, or a PEFT folder / `adapter_model.safetensors`) and builds
/// its `compat` block.
///
/// # Errors
/// `unknown_adapter_format`, `not_an_adapter`, `not_plain_lora`, `unpaired_lora_tensor`, `bad_lora_shape`,
/// `mixed_rank`, `no_lora_tensors`, `bad_adapter_config`, and reader errors.
pub fn inspect_adapter(path: &Path) -> Result<LoraCompat, String> {
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    if path.is_dir() {
        return inspect_peft(&path.join("adapter_model.safetensors"));
    }
    if name.ends_with(".gguf") {
        return inspect_gguf(path);
    }
    if name.ends_with(".nxu") {
        return inspect_nxu(path);
    }
    if name.ends_with(".safetensors") {
        return inspect_peft(path);
    }
    Err("unknown_adapter_format".into())
}

fn finish(
    format: &str,
    base: BaseRef,
    rank: u64,
    alpha_milli: u64,
    targets: Vec<Target>,
) -> LoraCompat {
    let fp = shape_fingerprint(&targets);
    LoraCompat {
        format: format.into(),
        base,
        rank,
        alpha_milli,
        targets,
        shape_fingerprint: fp,
        tested_on: vec![],
    }
}

fn inspect_nxu(path: &Path) -> Result<LoraCompat, String> {
    let h = read_safetensors(path)?;
    let m: serde_json::Value = serde_json::from_str(h.meta.get("nxu").ok_or("not_an_adapter")?)
        .map_err(|_| "not_an_adapter")?;
    if m["kind"] != "lora_delta" {
        return Err("not_an_adapter".into());
    }
    let (a, b) = split_st(&h.tensors)?;
    let (targets, rank) = targets_from_pairs(&a, &b, false)?;
    let arch = m["base"]["arch"].as_str().map(String::from);
    Ok(finish(
        "nxu",
        BaseRef {
            name: None,
            sha256: m["base"]["sha256"]
                .as_str()
                .filter(|s| hex64(s))
                .map(String::from),
            family: arch.as_deref().map(family_of),
            architecture: arch,
            params: m["base"]["params"].as_u64(),
        },
        rank,
        m["alpha_milli"].as_u64().unwrap_or(rank * 1000),
        targets,
    ))
}

fn inspect_peft(st: &Path) -> Result<LoraCompat, String> {
    let h = read_safetensors(st)?;
    let (a, b) = split_st(&h.tensors)?;
    let (targets, rank) = targets_from_pairs(&a, &b, false)?;
    let mut base = BaseRef::default();
    let mut alpha_milli = rank * 1000;
    let cfg_path = st.with_file_name("adapter_config.json");
    if let Ok(meta) = std::fs::symlink_metadata(&cfg_path) {
        // SECURITY: a regular small file only (CWE-59, CWE-400).
        if !meta.is_file() || meta.len() > 1 << 20 {
            return Err("bad_adapter_config".into());
        }
        let c: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&cfg_path).map_err(|_| "read_failed")?)
                .map_err(|_| "bad_adapter_config")?;
        if c["peft_type"].as_str().is_some_and(|p| p != "LORA") {
            return Err("not_plain_lora".into());
        }
        base.name = c["base_model_name_or_path"]
            .as_str()
            .filter(|s| text_ok(s, 200))
            .map(String::from);
        if let Some(al) = c["lora_alpha"].as_f64() {
            if al.is_finite() && (0.0..=1e6).contains(&al) {
                alpha_milli = (al * 1000.0).round() as u64;
            }
        }
    }
    Ok(finish("peft-safetensors", base, rank, alpha_milli, targets))
}

fn inspect_gguf(path: &Path) -> Result<LoraCompat, String> {
    let h = read_gguf(path)?;
    if h.meta.get("general.type").map(String::as_str) != Some("adapter")
        || h.meta.get("adapter.type").map(String::as_str) != Some("lora")
    {
        return Err("not_an_adapter".into());
    }
    let (mut a, mut b) = (BTreeMap::new(), BTreeMap::new());
    for (k, t) in &h.tensors {
        if let Some(s) = k.strip_suffix(".weight.lora_a") {
            a.insert(s.to_string(), t.shape.clone());
        } else if let Some(s) = k.strip_suffix(".weight.lora_b") {
            b.insert(s.to_string(), t.shape.clone());
        } else {
            return Err("not_plain_lora".into());
        }
    }
    let (targets, rank) = targets_from_pairs(&a, &b, true)?;
    let arch = h.meta.get("general.architecture").cloned();
    let alpha_milli = h
        .meta
        .get("adapter.lora.alpha")
        .and_then(|s| s.parse::<f64>().ok())
        .filter(|v| v.is_finite() && *v >= 0.0 && *v <= 1e6)
        .map(|v| (v * 1000.0).round() as u64)
        .unwrap_or(rank * 1000);
    Ok(finish(
        "gguf-lora",
        BaseRef {
            name: h
                .meta
                .get("general.base_model.0.name")
                .filter(|s| text_ok(s, 200))
                .cloned(),
            sha256: None,
            family: arch.as_deref().map(family_of),
            architecture: arch,
            params: None,
        },
        rank,
        alpha_milli,
        targets,
    ))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::tensors::testgguf::gguf;

    /// Writes a safetensors header-only file (data area left empty; readers never touch it).
    pub(crate) fn write_st(
        path: &Path,
        tensors: &[(&str, Vec<u64>)],
        meta: Option<serde_json::Value>,
    ) {
        let mut m = serde_json::Map::new();
        for (n, s) in tensors {
            m.insert(
                (*n).into(),
                serde_json::json!({"dtype": "F32", "shape": s, "data_offsets": [0, 0]}),
            );
        }
        if let Some(md) = meta {
            m.insert("__metadata__".into(), md);
        }
        let h = serde_json::to_vec(&serde_json::Value::Object(m)).unwrap();
        let mut b = (h.len() as u64).to_le_bytes().to_vec();
        b.extend_from_slice(&h);
        std::fs::write(path, b).unwrap();
    }

    pub(crate) fn tmp(tag: &str) -> std::path::PathBuf {
        use std::sync::atomic::{AtomicUsize, Ordering};
        static N: AtomicUsize = AtomicUsize::new(0);
        std::fs::create_dir_all(std::env::temp_dir()).unwrap();
        loop {
            let d = std::env::temp_dir().join(format!(
                "nxshare-{tag}-{}-{}",
                std::process::id(),
                N.fetch_add(1, Ordering::SeqCst)
            ));
            // A process id comes back after some time, so a folder of an older run can have this name: take the next.
            match std::fs::create_dir(&d) {
                Ok(()) => return d,
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(e) => panic!("{e}"),
            }
        }
    }

    #[test]
    fn peft_and_gguf_give_same_fingerprint() {
        let d = tmp("lora");
        let st = d.join("adapter_model.safetensors");
        write_st(
            &st,
            &[
                (
                    "base_model.model.model.layers.0.self_attn.q_proj.lora_A.weight",
                    vec![8, 64],
                ),
                (
                    "base_model.model.model.layers.0.self_attn.q_proj.lora_B.weight",
                    vec![64, 8],
                ),
                (
                    "base_model.model.model.layers.0.mlp.down_proj.lora_A.weight",
                    vec![8, 172],
                ),
                (
                    "base_model.model.model.layers.0.mlp.down_proj.lora_B.weight",
                    vec![64, 8],
                ),
            ],
            None,
        );
        std::fs::write(
            d.join("adapter_config.json"),
            r#"{"peft_type":"LORA","base_model_name_or_path":"Qwen/Qwen2.5-0.5B","lora_alpha":16,"r":8}"#,
        )
        .unwrap();
        let p = inspect_adapter(&d).unwrap();
        assert_eq!(p.rank, 8);
        assert_eq!(p.alpha_milli, 16_000);
        assert_eq!(p.base.name.as_deref(), Some("Qwen/Qwen2.5-0.5B"));
        assert_eq!(p.targets[0].name, "blk.0.attn_q");
        p.check().unwrap();

        let g = d.join("a.gguf");
        std::fs::write(
            &g,
            gguf(
                &[
                    ("general.type", "adapter"),
                    ("adapter.type", "lora"),
                    ("general.architecture", "qwen2"),
                ],
                &[("adapter.lora.alpha", 16.0)],
                &[
                    ("blk.0.attn_q.weight.lora_a", vec![64, 8]),
                    ("blk.0.attn_q.weight.lora_b", vec![8, 64]),
                    ("blk.0.ffn_down.weight.lora_a", vec![172, 8]),
                    ("blk.0.ffn_down.weight.lora_b", vec![8, 64]),
                ],
            ),
        )
        .unwrap();
        let q = inspect_adapter(&g).unwrap();
        assert_eq!(q.shape_fingerprint, p.shape_fingerprint);
        assert_eq!(q.base.family.as_deref(), Some("qwen2"));
        std::fs::remove_dir_all(&d).ok();
    }

    #[test]
    fn refuses_non_lora_and_tampered_compat() {
        let d = tmp("lora-bad");
        let st = d.join("adapter_model.safetensors");
        write_st(
            &st,
            &[
                ("model.layers.0.self_attn.q_proj.lora_A.weight", vec![8, 64]),
                ("model.embed_tokens.weight", vec![100, 64]),
            ],
            None,
        );
        assert_eq!(inspect_adapter(&st).unwrap_err(), "not_plain_lora");
        write_st(
            &st,
            &[("model.layers.0.self_attn.q_proj.lora_A.weight", vec![8, 64])],
            None,
        );
        assert_eq!(inspect_adapter(&st).unwrap_err(), "unpaired_lora_tensor");
        write_st(
            &st,
            &[
                ("model.layers.0.self_attn.q_proj.lora_A.weight", vec![8, 64]),
                ("model.layers.0.self_attn.q_proj.lora_B.weight", vec![64, 4]),
            ],
            None,
        );
        assert_eq!(inspect_adapter(&st).unwrap_err(), "bad_lora_shape");
        let mut c = finish(
            "nxu",
            BaseRef::default(),
            8,
            8000,
            vec![Target {
                name: "blk.0.attn_q".into(),
                input: 64,
                output: 64,
            }],
        );
        c.check().unwrap();
        c.targets[0].output = 65;
        assert_eq!(c.check().unwrap_err(), "bad_compat");
        std::fs::remove_dir_all(&d).ok();
    }

    #[test]
    fn nxu_reads_base_hash() {
        let d = tmp("nxu");
        let p = d.join("u.nxu");
        let manifest = serde_json::json!({"kind": "lora_delta", "alpha_milli": 16000,
            "base": {"arch": "qwen2", "params": 494032768u64, "sha256": "ab".repeat(32)}});
        write_st(
            &p,
            &[
                ("model.layers.0.self_attn.v_proj.lora_A.weight", vec![4, 64]),
                ("model.layers.0.self_attn.v_proj.lora_B.weight", vec![16, 4]),
            ],
            Some(serde_json::json!({"nxu": manifest.to_string()})),
        );
        let c = inspect_adapter(&p).unwrap();
        assert_eq!(c.base.sha256.as_deref(), Some("ab".repeat(32).as_str()));
        assert_eq!(c.rank, 4);
        assert_eq!(
            c.targets[0],
            Target {
                name: "blk.0.attn_v".into(),
                input: 64,
                output: 16
            }
        );
        std::fs::remove_dir_all(&d).ok();
    }
}
