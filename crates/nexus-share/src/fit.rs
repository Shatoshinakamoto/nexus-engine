// =============================================================================
// File: crates/nexus-share/src/fit.rs
// Purpose: fit grades (plan row CSH-7): for a shared LoRA adapter and one of the person's own models, say how
//          well they fit, best first: Exact, Same weights (other format or quant), Compatible variant, Reported
//          working, Same family (untested), Unknown, Incompatible, each with a plain reason. Also the model
//          profile (architecture, family, layer shapes, digest) read from GGUF or safetensors headers, and the
//          `compat` block of `model` packages.
// Inputs / trust boundaries: the adapter's `compat` block (from a signed but UNTRUSTED publisher), the person's
//          model files (trusted location, untrusted bytes), the lineage graph (mixed trust, see lineage.rs), and
//          signed "works with" counts from other people (UNTRUSTED, CSH-25).
// Outputs: a [`Fit`] with the grade, the reason and whether one-click apply is allowed.
// Security controls:
//   - Fail safe (OWASP LLM09 over-reliance): only shape-proven grades (Exact, Same weights, Compatible variant)
//     allow one-click apply; "reported" needs an extra confirm; the runtime's own load check stays the final
//     word (CSH-R3). A stated base hash alone never gives Exact unless the person's file hash equals it.
//   - Reports use the Wilson lower bound (z = 1.96) with a minimum of 3 reports, so a few fake votes cannot
//     lift an adapter to "reported working" (CWE-345, Sybil resistance is the vote layer's job).
//   - CWE-400: hashing is optional and streamed; header reads go through tensors.rs caps.
// Dependencies: serde, sha2, crate::lora, crate::lineage, crate::tensors.
// =============================================================================

//! Model profiles, fit grades and the `model` kind's `compat` block.

use std::collections::BTreeMap;
use std::io::Read;
use std::path::Path;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::lineage::{Lineage, Source};
use crate::lora::{family_of, LoraCompat};
use crate::tensors::{base_layer_shapes, read_gguf, read_safetensors};

/// What is known about one of the person's models.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelProfile {
    /// `gguf`, `safetensors`, or `unknown` (e.g. `.nxm` before a reader is wired in).
    pub format: String,
    /// SHA-256 of the single weights file, or of the sorted shard digests (`set:` form) for sharded safetensors.
    pub sha256: Option<String>,
    pub name: Option<String>,
    pub architecture: Option<String>,
    pub family: Option<String>,
    /// Normalized layer name -> (in, out).
    pub layers: BTreeMap<String, (u64, u64)>,
}

/// The `compat` block of a `model` package.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModelCompat {
    pub format: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub architecture: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub family: Option<String>,
    /// `sha256:` over the sorted `name:in:out` lines of all 2-D layers.
    pub layer_fingerprint: String,
    pub layer_count: u64,
}

fn text_ok(s: &Option<String>) -> bool {
    s.as_deref()
        .is_none_or(|t| !t.is_empty() && t.len() <= 64 && !t.chars().any(|c| c.is_control()))
}

impl ModelCompat {
    /// Checks the block.
    ///
    /// # Errors
    /// `bad_compat`.
    pub fn check(&self) -> Result<(), String> {
        let ok = ["gguf", "safetensors", "unknown"].contains(&self.format.as_str())
            && text_ok(&self.architecture)
            && text_ok(&self.family)
            && self.layer_fingerprint.len() == 71
            && self.layer_fingerprint.starts_with("sha256:")
            && self.layer_count <= 1_000_000;
        if ok {
            Ok(())
        } else {
            Err("bad_compat".into())
        }
    }
}

impl ModelProfile {
    /// The `compat` block for a `model` package made from this profile.
    pub fn to_compat(&self) -> ModelCompat {
        let mut h = Sha256::new();
        for (n, (i, o)) in &self.layers {
            h.update(format!("{n}:{i}:{o}\n").as_bytes());
        }
        ModelCompat {
            format: self.format.clone(),
            architecture: self.architecture.clone(),
            family: self.family.clone(),
            layer_fingerprint: format!("sha256:{}", hex::encode(h.finalize())),
            layer_count: self.layers.len() as u64,
        }
    }
}

fn sha256_file(p: &Path) -> Result<String, String> {
    let mut f = std::fs::File::open(p).map_err(|_| "read_failed")?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let n = f.read(&mut buf).map_err(|_| "read_failed")?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(hex::encode(h.finalize()))
}

/// True when the file starts with the GGUF magic `GGUF`. Only 4 bytes are read.
///
/// Used for single files whose name says nothing about the format, such as Ollama's content-addressed blobs
/// (`sha256-<hash>`; PC finding CSH-PC-2, 2026-12-21). The header reader checks the rest.
pub fn has_gguf_magic(p: &Path) -> bool {
    let Ok(mut f) = std::fs::File::open(p) else {
        return false;
    };
    let mut m = [0u8; 4];
    f.read_exact(&mut m).is_ok() && &m == b"GGUF"
}

/// Reads a model's profile from a `.gguf` file (or any single file with the GGUF magic, such as an Ollama blob), a `.safetensors` file, or a folder of safetensors shards.
///
/// `hash = true` also computes the weights digest (slow for big models: the caller should cache it).
///
/// # Errors
/// `no_weights`, `several_gguf`, reader errors.
pub fn profile_model(path: &Path, hash: bool) -> Result<ModelProfile, String> {
    let mut p = ModelProfile::default();
    let files: Vec<std::path::PathBuf> = if path.is_dir() {
        let mut v: Vec<_> = crate::kinds::list_files(path)?
            .into_iter()
            .map(|(_, f)| f)
            .filter(|f| {
                let n = f.to_string_lossy().to_ascii_lowercase();
                n.ends_with(".gguf")
                    || (n.ends_with(".safetensors") && !n.ends_with("adapter_model.safetensors"))
            })
            .collect();
        v.sort();
        v
    } else {
        vec![path.to_path_buf()]
    };
    // A single file is GGUF by its magic bytes, whatever its name; in a folder only `.gguf` names count, so a
    // folder of unrelated blobs is not read file by file.
    let single_gguf = !path.is_dir() && has_gguf_magic(path);
    let ggufs: Vec<_> = files
        .iter()
        .filter(|f| single_gguf || f.to_string_lossy().to_ascii_lowercase().ends_with(".gguf"))
        .collect();
    if ggufs.len() > 1 {
        return Err("several_gguf".into());
    }
    if let Some(g) = ggufs.first() {
        let h = read_gguf(g)?;
        p.format = "gguf".into();
        p.architecture = h.meta.get("general.architecture").cloned();
        p.name = h.meta.get("general.name").cloned();
        p.layers = base_layer_shapes(&h);
        if hash {
            p.sha256 = Some(sha256_file(g)?);
        }
    } else {
        let sts: Vec<_> = files
            .iter()
            .filter(|f| {
                f.to_string_lossy()
                    .to_ascii_lowercase()
                    .ends_with(".safetensors")
            })
            .collect();
        if sts.is_empty() {
            if path.is_dir() {
                p.format = "unknown".into();
                return Ok(p);
            }
            return Err("no_weights".into());
        }
        p.format = "safetensors".into();
        let mut digests = Vec::new();
        for s in &sts {
            let h = read_safetensors(s)?;
            p.layers.extend(base_layer_shapes(&h));
            if hash {
                digests.push(sha256_file(s)?);
            }
        }
        if hash {
            p.sha256 = Some(if digests.len() == 1 {
                digests.remove(0)
            } else {
                digests.sort();
                hex::encode(Sha256::digest(digests.join("\n").as_bytes()))
            });
        }
        // config.json next to the shards names the architecture.
        let cfg = if path.is_dir() {
            path.join("config.json")
        } else {
            path.with_file_name("config.json")
        };
        if let Ok(m) = std::fs::symlink_metadata(&cfg) {
            if m.is_file() && m.len() <= 1 << 20 {
                if let Ok(v) = serde_json::from_slice::<serde_json::Value>(
                    &std::fs::read(&cfg).unwrap_or_default(),
                ) {
                    p.architecture = v["model_type"]
                        .as_str()
                        .or_else(|| v["architectures"][0].as_str())
                        .map(String::from);
                }
            }
        }
    }
    p.family = p.architecture.as_deref().map(family_of);
    Ok(p)
}

/// The grades, best first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Grade {
    Exact,
    SameWeights,
    CompatibleVariant,
    ReportedWorking,
    SameFamilyUntested,
    Unknown,
    Incompatible,
}

impl Grade {
    /// Short label for cards.
    pub fn label(self) -> &'static str {
        match self {
            Grade::Exact => "Exact",
            Grade::SameWeights => "Same weights, other format or quant",
            Grade::CompatibleVariant => "Compatible variant",
            Grade::ReportedWorking => "Reported working",
            Grade::SameFamilyUntested => "Same family, untested",
            Grade::Unknown => "Unknown",
            Grade::Incompatible => "Incompatible",
        }
    }
}

/// A fit result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Fit {
    pub grade: Grade,
    pub label: String,
    pub reason: String,
    /// Apply in one click (shape-proven grades only).
    pub one_click: bool,
}

/// Signed "works with" counts for one adapter version on one model digest (CSH-25).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Reports {
    pub ok: u64,
    pub fail: u64,
}

/// Wilson score lower bound of `ok / (ok + fail)` at z = 1.96.
pub fn wilson_lower(ok: u64, fail: u64) -> f64 {
    let n = (ok + fail) as f64;
    if n == 0.0 {
        return 0.0;
    }
    let z = 1.96f64;
    let p = ok as f64 / n;
    let den = 1.0 + z * z / n;
    let centre = p + z * z / (2.0 * n);
    let margin = z * ((p * (1.0 - p) + z * z / (4.0 * n)) / n).sqrt();
    ((centre - margin) / den).max(0.0)
}

/// Minimum reports and Wilson bound for "reported working".
pub const MIN_REPORTS: u64 = 3;
/// Wilson lower bound needed for "reported working".
pub const MIN_WILSON: f64 = 0.5;

fn fit(grade: Grade, reason: impl Into<String>) -> Fit {
    Fit {
        grade,
        label: grade.label().into(),
        reason: reason.into(),
        one_click: matches!(
            grade,
            Grade::Exact | Grade::SameWeights | Grade::CompatibleVariant
        ),
    }
}

/// Why the model lacks the layer `name` (`blk.N.<part>`) that the adapter changes, in plain words.
///
/// Fused or differently built attention cannot take an adapter trained on separate q/k/v layers, so the grade stays
/// Incompatible; the reason only says which case it is (PC finding CSH-PC-2: 23 library models had no
/// `blk.0.attn_k`).
fn missing_reason(model: &ModelProfile, name: &str) -> String {
    let plain = format!("the model has no layer {name}");
    let Some(rest) = name.strip_prefix("blk.") else {
        return plain;
    };
    let Some((idx, part)) = rest.split_once('.') else {
        return plain;
    };
    let prefix = format!("blk.{idx}.");
    let in_block: Vec<&str> = model
        .layers
        .keys()
        .filter_map(|k| k.strip_prefix(&prefix))
        .collect();
    let attn_part = matches!(part, "attn_q" | "attn_k" | "attn_v");
    if attn_part && in_block.contains(&"attn_qkv") {
        return format!(
            "the model fuses q, k and v into one layer {prefix}attn_qkv; this adapter changes the separate layer {name}"
        );
    }
    if attn_part
        && in_block
            .iter()
            .any(|p| p.starts_with("attn_kv_a") || p.starts_with("attn_q_a"))
    {
        return format!(
            "the model uses multi-head latent attention (compressed q/kv layers); this adapter changes {name}"
        );
    }
    if in_block.is_empty() {
        return format!(
            "the model has no block {idx} (it has fewer layers); this adapter changes {name}"
        );
    }
    let other_has = model
        .layers
        .keys()
        .any(|k| k.starts_with("blk.") && k.ends_with(&format!(".{part}")));
    if attn_part && other_has && !in_block.iter().any(|p| p.starts_with("attn_")) {
        return format!(
            "block {idx} of the model has no attention layers (a hybrid or recurrent block); this adapter changes {name}"
        );
    }
    if !other_has && in_block.iter().all(|p| !p.starts_with("attn_")) {
        return format!(
            "the model has no {part} layers at all (a different architecture, e.g. a recurrent or embedding-only model); this adapter changes {name}"
        );
    }
    plain
}

/// Grades `adapter` against `model`.
///
/// `trusted` decides which lineage sources count for "same weights" (e.g. only NEXUS's own conversions and model
/// cards, not unknown publishers).
pub fn grade(
    adapter: &LoraCompat,
    model: &ModelProfile,
    lineage: &Lineage,
    reports: Option<Reports>,
    trusted: impl Fn(&Source) -> bool,
) -> Fit {
    // 1. Shapes: the strongest evidence. Every changed layer must exist with the same sizes.
    let shapes_known = !model.layers.is_empty();
    if shapes_known {
        for t in &adapter.targets {
            match model.layers.get(&t.name) {
                None => {
                    return fit(Grade::Incompatible, missing_reason(model, &t.name));
                }
                Some(&(i, o)) if i != t.input || o != t.output => {
                    return fit(
                        Grade::Incompatible,
                        format!(
                            "layer {} is {i}x{o} in the model but {}x{} in the adapter",
                            t.name, t.input, t.output
                        ),
                    );
                }
                _ => {}
            }
        }
    }
    let fam_a = adapter.base.family.clone();
    let fam_m = model
        .family
        .clone()
        .or_else(|| model.sha256.as_deref().and_then(|s| lineage.family(s)));
    if !shapes_known {
        if let (Some(a), Some(m)) = (&fam_a, &fam_m) {
            if a != m {
                return fit(
                    Grade::Incompatible,
                    format!("adapter is for {a}, model is {m}"),
                );
            }
        }
    }
    let base = adapter.base.sha256.as_deref();
    let msha = model.sha256.as_deref();
    if shapes_known {
        if let (Some(b), Some(m)) = (base, msha) {
            if b == m {
                return fit(Grade::Exact, "trained on this exact file");
            }
            if lineage.same_weights(b, m, &trusted) {
                return fit(
                    Grade::SameWeights,
                    "same base weights in another format or quant; every layer size matches",
                );
            }
        }
        return fit(
            Grade::CompatibleVariant,
            "every changed layer exists with the same sizes; this may be a different fine-tune, so results can differ",
        );
    }
    if let Some(r) = reports {
        if r.ok + r.fail >= MIN_REPORTS && wilson_lower(r.ok, r.fail) >= MIN_WILSON {
            return fit(
                Grade::ReportedWorking,
                format!(
                    "{} of {} people report it works on this model (layer sizes not checked here)",
                    r.ok,
                    r.ok + r.fail
                ),
            );
        }
    }
    if let (Some(b), Some(m)) = (base, msha) {
        if b == m {
            return fit(Grade::ReportedWorking, "the adapter names this file's hash, but layer sizes could not be read; confirm before applying");
        }
    }
    if fam_a.is_some() && fam_a == fam_m {
        return fit(
            Grade::SameFamilyUntested,
            "same family, but layer sizes could not be checked; a different size of the family will not load",
        );
    }
    fit(Grade::Unknown, "not enough information to tell")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lineage::{Edge, Relation};
    use crate::lora::{BaseRef, Target};

    fn adapter(base: Option<&str>) -> LoraCompat {
        let targets = vec![Target {
            name: "blk.0.attn_q".into(),
            input: 64,
            output: 64,
        }];
        LoraCompat {
            format: "nxu".into(),
            base: BaseRef {
                sha256: base.map(String::from),
                family: Some("qwen2".into()),
                ..Default::default()
            },
            rank: 8,
            alpha_milli: 8000,
            shape_fingerprint: crate::lora::shape_fingerprint(&targets),
            targets,
            tested_on: vec![],
        }
    }

    fn model(sha: &str, out: u64) -> ModelProfile {
        ModelProfile {
            format: "gguf".into(),
            sha256: Some(sha.into()),
            family: Some("qwen2".into()),
            layers: BTreeMap::from([("blk.0.attn_q".to_string(), (64, out))]),
            ..Default::default()
        }
    }

    #[test]
    fn grade_table() {
        let (a, b, c) = ("a".repeat(64), "b".repeat(64), "c".repeat(64));
        let mut g = Lineage::default();
        g.add_edge(Edge {
            child: b.clone(),
            parent: a.clone(),
            relation: Relation::QuantizedFrom,
            source: Source::NexusConversion,
        })
        .unwrap();
        let all = |_: &Source| true;
        let ad = adapter(Some(&a));
        assert_eq!(
            grade(&ad, &model(&a, 64), &g, None, all).grade,
            Grade::Exact
        );
        assert_eq!(
            grade(&ad, &model(&b, 64), &g, None, all).grade,
            Grade::SameWeights
        );
        assert_eq!(
            grade(&ad, &model(&c, 64), &g, None, all).grade,
            Grade::CompatibleVariant
        );
        assert_eq!(
            grade(&ad, &model(&c, 128), &g, None, all).grade,
            Grade::Incompatible
        );
        // Unknown shapes: reports, family, unknown.
        let mut m = model(&c, 64);
        m.layers.clear();
        assert_eq!(
            grade(&ad, &m, &g, Some(Reports { ok: 9, fail: 0 }), all).grade,
            Grade::ReportedWorking
        );
        assert_eq!(
            grade(&ad, &m, &g, Some(Reports { ok: 2, fail: 0 }), all).grade,
            Grade::SameFamilyUntested
        );
        m.family = Some("llama".into());
        assert_eq!(grade(&ad, &m, &g, None, all).grade, Grade::Incompatible);
        m.family = None;
        assert_eq!(grade(&ad, &m, &g, None, all).grade, Grade::Unknown);
        assert!(grade(&ad, &model(&a, 64), &g, None, all).one_click);
        assert!(!grade(&ad, &m, &g, Some(Reports { ok: 9, fail: 0 }), all).one_click);
    }

    #[test]
    fn missing_layer_reasons_name_the_case() {
        let ad = adapter(None);
        let g = Lineage::default();
        let all = |_: &Source| true;
        let with = |names: &[&str]| ModelProfile {
            format: "gguf".into(),
            layers: names.iter().map(|n| (n.to_string(), (64, 64))).collect(),
            ..Default::default()
        };
        let r = |m: &ModelProfile| {
            let f = grade(&ad, m, &g, None, all);
            assert_eq!(f.grade, Grade::Incompatible);
            f.reason
        };
        let fused = r(&with(&["blk.0.attn_qkv", "blk.0.ffn_up"]));
        assert!(fused.contains("fuses q, k and v"));
        assert!(!fused.contains("  "), "no stray spaces: {fused}");
        assert!(r(&with(&["blk.0.attn_kv_a_mqa", "blk.0.attn_q_a"])).contains("latent attention"));
        assert!(r(&with(&["blk.1.attn_q", "blk.0.ssm_in"])).contains("hybrid or recurrent"));
        assert!(r(&with(&["blk.1.ffn_up"])).contains("no block 0"));
        assert!(r(&with(&["blk.0.ssm_in", "blk.0.ssm_out"])).contains("no attn_q layers at all"));
    }

    #[test]
    fn a_single_file_is_gguf_by_its_magic() {
        let d = std::env::temp_dir().join(format!("nexus_share_magic_{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        // An Ollama-style blob name with a real GGUF header inside.
        let blob = d.join("sha256-0123abcd");
        std::fs::write(
            &blob,
            crate::tensors::testgguf::gguf(
                &[("general.architecture", "qwen2")],
                &[],
                &[("blk.0.attn_q.weight", vec![64, 64])],
            ),
        )
        .unwrap();
        assert!(has_gguf_magic(&blob));
        let p = profile_model(&blob, false).unwrap();
        assert_eq!(p.format, "gguf");
        assert!(p.layers.contains_key("blk.0.attn_q"));
        // A blob that is not GGUF still says no_weights.
        let other = d.join("sha256-feedbeef");
        std::fs::write(&other, b"{\"not\": \"weights\"}").unwrap();
        assert!(!has_gguf_magic(&other));
        assert_eq!(profile_model(&other, false).unwrap_err(), "no_weights");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn wilson_needs_volume() {
        assert!(wilson_lower(2, 0) < MIN_WILSON);
        assert!(wilson_lower(9, 0) > MIN_WILSON);
        assert!(wilson_lower(5, 5) < MIN_WILSON);
        assert_eq!(wilson_lower(0, 0), 0.0);
    }
}
