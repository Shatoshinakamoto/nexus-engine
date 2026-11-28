// =============================================================================
// File: crates/nexus-detect/src/grouping.rs
// Purpose: Store layout recognisers (`UNX-FMT-07`: HuggingFace Hub cache,
//          LM Studio store, ComfyUI/A1111 folder hints), split GGUF shard &
//          sidecar grouping (`UNX-FMT-08`: `-NNNNN-of-NNNNN.gguf` + `mmproj` +
//          Piper `.onnx.json`), partial-download skip rules, and cross-store
//          tensor-payload digest & quantization variant grouping (`UNX-DET-15`).
// Inputs:  Relative paths under an approved `ConfinedRoot`, `GgufSplit` headers,
//          and `TagRecord` lists.
// Outputs: `StoreClassification`, `GgufShardGroup`, `SidecarPairing`,
//          `SkippedEntry`, `VariantSet`, and `compute_tensor_payload_digest`.
// Trust boundary: Filenames, directory names, symlinks in HF cache snapshots,
//                 and split shard header keys are all untrusted.
// Security controls:
//   - UNX-SR-04 / CWE-22 / CWE-59: HuggingFace Hub cache snapshot links are
//     accepted ONLY when they are relative paths (`../../blobs/<hex>`) whose
//     lexical normalisation stays inside the same `models--*` folder under the
//     approved root; escaping or absolute symlinks are refused.
//   - UNX-SR-02 / UNX-SR-09: ComfyUI/A1111 subfolder names (`loras/`, `vae/`,
//     ...) emit `Trust::Guessed` hints only and never override `Derived` tags.
//   - CWE-190 / CWE-400: Shard counts (`<= 1024`), file counts, and streaming
//     SHA-256 reads (`256 KiB` chunks) are strictly bounded.
// Dependencies: `serde`, `sha2`, `std`.
// =============================================================================

//! Store layout recognisers (`UNX-FMT-07`), shard/sidecar grouping (`UNX-FMT-08`),
//! partial-download skipping & variant deduplication (`UNX-DET-15`).

use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::gguf::GgufSplit;
use crate::record::{Provenance, TagRecord, Trust};
use crate::{DetectError, Result};

/// Maximum shards permitted in a single split GGUF group (`CWE-400`).
pub const MAX_GGUF_SHARDS: u64 = 1024;

/// Store provenance layout identified from directory structure (`UNX-FMT-07`, `DR-05`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum StoreKind {
    /// Local Ollama store (`manifests/` + `blobs/`).
    OllamaStore,
    /// HuggingFace Hub cache (`models--<org>--<repo>/snapshots/<rev>/`).
    HuggingFaceCache,
    /// LM Studio store (`<publisher>/<repo>/<file>.gguf`).
    LmStudioStore,
    /// Diffusers (`model_index.json`) or Transformers (`config.json`) folder.
    ModelFolder,
    /// ComfyUI / A1111 subfolder (`checkpoints/`, `loras/`, `vae/`, `controlnet/`, ...).
    ComfySubfolder,
    /// Plain user folder.
    PlainFolder,
}

impl StoreKind {
    /// Human-readable group heading for `DR-05` ("On this computer").
    pub fn display_label(&self) -> &'static str {
        match self {
            Self::OllamaStore => "Ollama store",
            Self::HuggingFaceCache => "Hugging Face cache",
            Self::LmStudioStore => "LM Studio",
            Self::ModelFolder => "Model folders",
            Self::ComfySubfolder => "ComfyUI / A1111 folders",
            Self::PlainFolder => "Local files",
        }
    }

    /// Maps the store layout to `TagRecord` [`Provenance`].
    pub fn to_provenance(&self) -> Provenance {
        match self {
            Self::OllamaStore | Self::HuggingFaceCache | Self::LmStudioStore => {
                Provenance::HubDownload
            }
            Self::ModelFolder | Self::ComfySubfolder | Self::PlainFolder => Provenance::Imported,
        }
    }
}

/// Classification of a relative path inside a scanned library root (`UNX-FMT-07`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoreClassification {
    /// Store layout kind.
    pub kind: StoreKind,
    /// Logical repository or folder label (`org/repo` for HF/LM Studio), path-free.
    pub repo_id: Option<String>,
    /// Snapshot revision commit hash for HF Hub cache, when present.
    pub revision: Option<String>,
    /// Optional `Trust::Guessed` role hint from ComfyUI/A1111 folder naming.
    pub guessed_role_hint: Option<String>,
    /// Always `Trust::Guessed` for folder hints (`UNX-SR-09`).
    pub hint_trust: Trust,
}

/// Classifies a confined relative path into its store layout (`UNX-FMT-07`).
pub fn classify_store_layout(rel_path: &Path) -> StoreClassification {
    let parts: Vec<String> = rel_path
        .components()
        .filter_map(|c| match c {
            Component::Normal(s) => Some(s.to_string_lossy().into_owned()),
            _ => None,
        })
        .collect();

    // 1. HuggingFace Hub cache: `.../models--<org>--<repo>/snapshots/<rev>/<file>`
    for (idx, seg) in parts.iter().enumerate() {
        if let Some(rest) = seg.strip_prefix("models--") {
            let repo_id = rest.replacen("--", "/", 1);
            let revision = if parts.get(idx + 1).map(String::as_str) == Some("snapshots") {
                parts.get(idx + 2).cloned()
            } else {
                None
            };
            return StoreClassification {
                kind: StoreKind::HuggingFaceCache,
                repo_id: (!repo_id.is_empty()).then_some(repo_id),
                revision,
                guessed_role_hint: None,
                hint_trust: Trust::Guessed,
            };
        }
    }

    // 2. Ollama store: `manifests/...` or `blobs/sha256-...`
    if parts
        .first()
        .is_some_and(|p| p == "manifests" || p == "manifests-v2" || p == "blobs")
    {
        return StoreClassification {
            kind: StoreKind::OllamaStore,
            repo_id: None,
            revision: None,
            guessed_role_hint: None,
            hint_trust: Trust::Guessed,
        };
    }

    // 3. ComfyUI / Automatic1111 well-known subfolders (`Trust::Guessed` only!).
    for seg in &parts {
        let lower = seg.to_ascii_lowercase();
        let role = match lower.as_str() {
            "loras" | "lora" => Some("lora"),
            "vae" => Some("vae"),
            "controlnet" => Some("controlnet"),
            "clip_vision" => Some("vision-encoder"),
            "upscale_models" | "esrgan" => Some("upscaler"),
            "embeddings" => Some("textual-inversion"),
            "checkpoints" | "diffusion_models" | "unet" => Some("checkpoint-bundle"),
            _ => None,
        };
        if let Some(r) = role {
            return StoreClassification {
                kind: StoreKind::ComfySubfolder,
                repo_id: None,
                revision: None,
                guessed_role_hint: Some(r.into()),
                hint_trust: Trust::Guessed,
            };
        }
    }

    // 4. LM Studio layout: `<publisher>/<repo>/<file>.gguf` (exactly 3+ segments ending in `.gguf`).
    if parts.len() >= 3
        && parts
            .last()
            .is_some_and(|f| f.to_ascii_lowercase().ends_with(".gguf"))
        && parts[parts.len() - 2].to_ascii_lowercase().contains("gguf")
    {
        let pub_org = &parts[parts.len() - 3];
        let repo = &parts[parts.len() - 2];
        return StoreClassification {
            kind: StoreKind::LmStudioStore,
            repo_id: Some(format!("{pub_org}/{repo}")),
            revision: None,
            guessed_role_hint: None,
            hint_trust: Trust::Guessed,
        };
    }

    StoreClassification {
        kind: StoreKind::PlainFolder,
        repo_id: None,
        revision: None,
        guessed_role_hint: None,
        hint_trust: Trust::Guessed,
    }
}

/// Validates a HuggingFace Hub snapshot relative symlink target (`../../blobs/<hex>`)
/// so snapshot entries resolve cleanly ONLY when confined inside the same
/// `models--<org>--<repo>` cache directory (`UNX-FMT-07`, `UNX-SR-04`, `CWE-59`).
pub fn resolve_contained_hf_snapshot_link(
    snapshot_entry_rel: &Path,
    link_target: &Path,
) -> Option<PathBuf> {
    // SECURITY: Reject absolute targets, Windows prefixes, or root escapes.
    if link_target.is_absolute() {
        return None;
    }
    let mut stack: Vec<String> = Vec::new();
    let parent = snapshot_entry_rel.parent()?;
    for c in parent.components() {
        match c {
            Component::Normal(s) => stack.push(s.to_string_lossy().into_owned()),
            _ => return None,
        }
    }
    let models_dir_idx = stack.iter().position(|s| s.starts_with("models--"))?;
    let anchor_prefix = stack[..=models_dir_idx].to_vec();

    for c in link_target.components() {
        match c {
            Component::CurDir => {}
            Component::ParentDir => {
                // Must never pop past `models--<org>--<repo>`!
                if stack.len() <= anchor_prefix.len() {
                    return None;
                }
                stack.pop();
            }
            Component::Normal(s) => stack.push(s.to_string_lossy().into_owned()),
            _ => return None,
        }
    }
    if !stack.starts_with(&anchor_prefix) {
        return None;
    }
    let mut resolved = PathBuf::new();
    for seg in stack {
        resolved.push(seg);
    }
    Some(resolved)
}

// ----------------------------------------------------------------------------
// UNX-DET-15: Partial-download & zero-byte placeholder skip rules.
// ----------------------------------------------------------------------------

/// Reason why a file was skipped rather than reported as a corrupt model (`UNX-DET-15`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SkipReason {
    /// Known incomplete-download suffix (`.part`, `.partial`, `.aria2`, `.crdownload`, ...).
    IncompleteDownload,
    /// `0`-byte placeholder or lock file.
    ZeroBytePlaceholder,
    /// Auxiliary hash or lock metadata file (`.lock`, `.sha256`).
    LockOrChecksumSidecar,
}

/// Record of a skipped file in a scanned folder (`UNX-DET-15`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SkippedFile {
    /// Display-safe filename (never a full host path).
    pub file_name: String,
    /// Reason for skipping.
    pub reason: SkipReason,
}

/// Checks whether a candidate file should be skipped before byte sniffing (`UNX-DET-15`).
pub fn classify_skippable_file(file_name: &str, byte_len: u64) -> Option<SkipReason> {
    let lower = file_name.to_ascii_lowercase();
    for suffix in [
        ".part",
        ".partial",
        ".aria2",
        ".crdownload",
        ".incomplete",
        ".download",
        ".tmp",
        ".temp",
        ".opdownload",
    ] {
        if lower.ends_with(suffix) {
            return Some(SkipReason::IncompleteDownload);
        }
    }
    for suffix in [".lock", ".sha256", ".md5"] {
        if lower.ends_with(suffix) {
            return Some(SkipReason::LockOrChecksumSidecar);
        }
    }
    if byte_len == 0 {
        return Some(SkipReason::ZeroBytePlaceholder);
    }
    None
}

// ----------------------------------------------------------------------------
// UNX-FMT-08: Split GGUF shards (`-NNNNN-of-NNNNN.gguf`) & `mmproj` / `.onnx.json` sidecars.
// ----------------------------------------------------------------------------

/// Parsed `-NNNNN-of-NNNNN.gguf` filename pattern (`1`-based in filename, `0`-based in `split.no`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParsedShardFilename {
    /// Base stem before `-00001-of-00003`.
    pub stem: String,
    /// 1-based shard index from filename (`1..=total`).
    pub index_1based: u64,
    /// Total shard count declared in filename.
    pub total: u64,
}

/// Parses `<stem>-00001-of-00003.gguf` without regex backtracking (`UNX-FMT-08`).
pub fn parse_gguf_shard_filename(file_name: &str) -> Option<ParsedShardFilename> {
    let base = file_name
        .strip_suffix(".gguf")
        .or_else(|| file_name.strip_suffix(".GGUF"))?;
    let (before_total, total_str) = base.rsplit_once("-of-")?;
    if total_str.len() < 2 || total_str.len() > 6 || !total_str.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let (stem, idx_str) = before_total.rsplit_once('-')?;
    if stem.is_empty()
        || idx_str.len() != total_str.len()
        || !idx_str.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let idx: u64 = idx_str.parse().ok()?;
    let total: u64 = total_str.parse().ok()?;
    if idx == 0 || total < 2 || idx > total || total > MAX_GGUF_SHARDS {
        return None;
    }
    Some(ParsedShardFilename {
        stem: stem.to_string(),
        index_1based: idx,
        total,
    })
}

/// Validation summary for a split GGUF shard group (`UNX-FMT-08`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GgufShardGroup {
    /// Shared model stem.
    pub stem: String,
    /// Expected shard count.
    pub expected_shards: u64,
    /// Present 1-based shard indices in ascending order.
    pub present_shards: Vec<u64>,
    /// Missing 1-based shard indices (`empty` when complete).
    pub missing_shards: Vec<u64>,
    /// Sum of tensor counts across present shards.
    pub summed_tensors: u64,
    /// Header disagreements (`split.no` / `split.count` / `split.tensors.count` mismatch).
    pub header_disagreements: Vec<String>,
    /// True when all shards are present and no header disagreement exists.
    pub complete: bool,
}

/// Evaluates completeness and header agreement across split GGUF shards (`UNX-FMT-08`).
pub fn evaluate_gguf_shard_group(
    stem: &str,
    shards: &[(ParsedShardFilename, Option<GgufSplit>, u64)],
) -> GgufShardGroup {
    let expected = shards.first().map(|(p, _, _)| p.total).unwrap_or(0);
    let mut present_set = BTreeSet::new();
    let mut disagreements = Vec::new();
    let mut summed_tensors = 0u64;
    let mut declared_total_tensors: Option<u64> = None;

    for (parsed, split_opt, shard_tensor_count) in shards {
        present_set.insert(parsed.index_1based);
        summed_tensors = summed_tensors.saturating_add(*shard_tensor_count);
        if parsed.total != expected {
            disagreements.push(format!(
                "shard {} filename declares total {}, expected {}",
                parsed.index_1based, parsed.total, expected
            ));
        }
        if let Some(sp) = split_opt {
            if sp.no.saturating_add(1) != parsed.index_1based {
                disagreements.push(format!(
                    "shard {} header split.no={} disagrees with filename index",
                    parsed.index_1based, sp.no
                ));
            }
            if sp.count != expected {
                disagreements.push(format!(
                    "shard {} header split.count={} disagrees with filename count {}",
                    parsed.index_1based, sp.count, expected
                ));
            }
            if let Some(tc) = sp.tensors_count {
                if let Some(prev) = declared_total_tensors {
                    if prev != tc {
                        disagreements.push(format!(
                            "shards disagree on split.tensors.count ({prev} vs {tc})"
                        ));
                    }
                } else {
                    declared_total_tensors = Some(tc);
                }
            }
        }
    }

    let missing: Vec<u64> = (1..=expected)
        .filter(|idx| !present_set.contains(idx))
        .collect();
    if missing.is_empty() {
        if let Some(expected_tc) = declared_total_tensors {
            if summed_tensors != expected_tc {
                disagreements.push(format!(
                    "summed tensor count {summed_tensors} != split.tensors.count {expected_tc}"
                ));
            }
        }
    }

    let complete = expected >= 2 && missing.is_empty() && disagreements.is_empty();
    GgufShardGroup {
        stem: stem.to_string(),
        expected_shards: expected,
        present_shards: present_set.into_iter().collect(),
        missing_shards: missing,
        summed_tensors,
        header_disagreements: disagreements,
        complete,
    }
}

/// True when a `.gguf` filename or header identifies an `mmproj` multimodal projector sidecar (`UNX-FMT-08`).
pub fn is_mmproj_sidecar(file_name: &str, general_type: Option<&str>, has_clip_keys: bool) -> bool {
    if general_type
        .is_some_and(|t| t.eq_ignore_ascii_case("mmproj") || t.eq_ignore_ascii_case("projector"))
    {
        return true;
    }
    if has_clip_keys {
        return true;
    }
    let lower = file_name.to_ascii_lowercase();
    lower.starts_with("mmproj") || lower.contains("-mmproj") || lower.contains("_mmproj")
}

/// Sidecar pairing discovered in a directory (`UNX-FMT-08`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SidecarPairing {
    /// Primary model filename.
    pub primary_file: String,
    /// Bound sidecar filename (`mmproj-*.gguf` or `<voice>.onnx.json`).
    pub sidecar_file: String,
    /// Kind of pairing (`"gguf-mmproj"` or `"piper-onnx-json"`).
    pub pairing_kind: String,
}

/// Pairs `mmproj` GGUF sidecars with sibling GGUF language models and `.onnx.json`
/// voice configs with sibling `.onnx` models in the same folder (`UNX-FMT-08`).
pub fn pair_directory_sidecars(file_names: &[String]) -> Vec<SidecarPairing> {
    let mut pairings = Vec::new();
    let set: BTreeSet<&str> = file_names.iter().map(String::as_str).collect();

    // 1. Piper `.onnx` + `.onnx.json`
    for name in file_names {
        if name.to_ascii_lowercase().ends_with(".onnx") {
            let candidate = format!("{name}.json");
            if set.contains(candidate.as_str()) {
                pairings.push(SidecarPairing {
                    primary_file: name.clone(),
                    sidecar_file: candidate,
                    pairing_kind: "piper-onnx-json".into(),
                });
            }
        }
    }

    // 2. GGUF LLM + `mmproj*.gguf` in the same folder
    let ggufs: Vec<&String> = file_names
        .iter()
        .filter(|f| f.to_ascii_lowercase().ends_with(".gguf"))
        .collect();
    let mmprojs: Vec<&String> = ggufs
        .iter()
        .copied()
        .filter(|f| is_mmproj_sidecar(f, None, false))
        .collect();
    let llms: Vec<&String> = ggufs
        .iter()
        .copied()
        .filter(|f| !is_mmproj_sidecar(f, None, false))
        .collect();

    if !mmprojs.is_empty() && !llms.is_empty() {
        for proj in &mmprojs {
            // Prefer stem prefix match, else bind when there is a single primary LLM in the folder.
            let proj_clean = proj
                .to_ascii_lowercase()
                .replace("mmproj-", "")
                .replace("-mmproj", "");
            let matched = llms
                .iter()
                .find(|llm| {
                    let stem = llm
                        .split(['-', '.', '_'])
                        .next()
                        .unwrap_or("")
                        .to_ascii_lowercase();
                    !stem.is_empty() && proj_clean.contains(&stem)
                })
                .copied()
                .or_else(|| (llms.len() == 1).then_some(llms[0]));
            if let Some(primary) = matched {
                pairings.push(SidecarPairing {
                    primary_file: primary.clone(),
                    sidecar_file: (*proj).clone(),
                    pairing_kind: "gguf-mmproj".into(),
                });
            }
        }
    }

    pairings
}

// ----------------------------------------------------------------------------
// UNX-DET-15: Tensor-payload digest & quantization variant deduplication.
// ----------------------------------------------------------------------------

/// Descriptor of one tensor slice inside a file for payload-only hashing (`UNX-DET-15`).
#[derive(Debug, Clone)]
pub struct TensorSliceSpec {
    pub name: String,
    pub dtype: String,
    pub shape: Vec<u64>,
    pub abs_offset: u64,
    pub byte_len: u64,
}

/// Computes a container-independent **tensor-payload digest** (`sha256:<64 hex>`)
/// over sorted `(name, dtype, shape, sha256(raw_tensor_bytes))` so two files
/// carrying identical tensor payloads (e.g. Ollama blob vs HF cache vs edited
/// metadata header) produce the exact same digest (`UNX-DET-15`).
pub fn compute_tensor_payload_digest<R: Read + Seek>(
    r: &mut R,
    file_len: u64,
    slices: &[TensorSliceSpec],
) -> Result<String> {
    let mut ordered: Vec<&TensorSliceSpec> = slices.iter().collect();
    ordered.sort_by(|a, b| a.name.cmp(&b.name));

    let mut outer = Sha256::new();
    outer.update(b"UNX_TENSOR_PAYLOAD_V1\0");
    let mut buf = vec![0u8; 256 * 1024];

    for spec in ordered {
        let end = spec
            .abs_offset
            .checked_add(spec.byte_len)
            .ok_or_else(|| DetectError::Limit("tensor slice end overflow".into()))?;
        if end > file_len {
            return Err(DetectError::Record(
                "tensor slice extends past end of file".into(),
            ));
        }
        r.seek(SeekFrom::Start(spec.abs_offset))?;
        let mut inner = Sha256::new();
        let mut rem = spec.byte_len;
        while rem > 0 {
            let take = (rem.min(buf.len() as u64)) as usize;
            r.read_exact(&mut buf[..take])?;
            inner.update(&buf[..take]);
            rem -= take as u64;
        }
        outer.update(spec.name.as_bytes());
        outer.update([0]);
        outer.update(spec.dtype.as_bytes());
        outer.update([0]);
        outer.update((spec.shape.len() as u64).to_le_bytes());
        for &d in &spec.shape {
            outer.update(d.to_le_bytes());
        }
        outer.update(inner.finalize());
    }

    Ok(format!("sha256:{}", crate::record::hex(&outer.finalize())))
}

/// Quantization / format variant set grouping models that share the same base
/// lineage or canonical family (`UNX-DET-15`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VariantSet {
    /// Canonical variant group key (shared `derived_from` target or normalised stem).
    pub group_key: String,
    /// Member `(subject.id, format.encoding, display_name)` entries.
    pub members: Vec<VariantMember>,
}

/// Single member inside a [`VariantSet`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VariantMember {
    pub subject_id: String,
    pub display_name: String,
    pub container: String,
    pub encoding: String,
}

/// Groups [`TagRecord`]s into [`VariantSet`]s when two or more models share the
/// same base-model lineage target or canonical quantization-stripped name (`UNX-DET-15`).
pub fn group_variant_sets(records: &[TagRecord]) -> Vec<VariantSet> {
    let mut map: BTreeMap<String, Vec<VariantMember>> = BTreeMap::new();
    for rec in records {
        let key = rec
            .architecture
            .derived_from
            .first()
            .map(|d| format!("lineage:{}", d.target.to_ascii_lowercase()))
            .unwrap_or_else(|| {
                format!(
                    "stem:{}:{}",
                    rec.architecture.arch,
                    strip_quant_suffix(&rec.subject.display_name)
                )
            });
        map.entry(key).or_default().push(VariantMember {
            subject_id: rec.subject.id.clone(),
            display_name: rec.subject.display_name.clone(),
            container: rec.format.container.clone(),
            encoding: rec.format.encoding.clone(),
        });
    }
    map.into_iter()
        .filter(|(_, members)| members.len() >= 2)
        .map(|(group_key, mut members)| {
            members.sort_by(|a, b| {
                a.encoding
                    .cmp(&b.encoding)
                    .then(a.subject_id.cmp(&b.subject_id))
            });
            VariantSet { group_key, members }
        })
        .collect()
}

fn strip_quant_suffix(name: &str) -> String {
    let mut base = name.to_ascii_lowercase();
    for ext in [".gguf", ".safetensors", ".nxm", ".nexus", ".onnx"] {
        if let Some(s) = base.strip_suffix(ext) {
            base = s.to_string();
        }
    }
    for q in [
        "-q4_k_m", "-q4_k_s", "-q5_k_m", "-q5_k_s", "-q6_k", "-q8_0", "-q4_0", "-f16", "-bf16",
        "-f32", ":q4_k_m", ":q8_0", ":f16", ":latest",
    ] {
        if let Some(s) = base.strip_suffix(q) {
            base = s.to_string();
        }
    }
    base
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hf_snapshot_link_stays_confined_to_model_repo_folder() {
        let snap = Path::new("models--Qwen--Qwen2.5-7B/snapshots/abc123/model.safetensors");
        let resolved =
            resolve_contained_hf_snapshot_link(snap, Path::new("../../blobs/deadbeef")).unwrap();
        assert_eq!(
            resolved,
            PathBuf::from("models--Qwen--Qwen2.5-7B/blobs/deadbeef")
        );

        // Escape past `models--Qwen--Qwen2.5-7B` MUST be refused (`UNX-SR-04`).
        assert!(
            resolve_contained_hf_snapshot_link(snap, Path::new("../../../etc/passwd")).is_none()
        );
    }

    #[test]
    fn skips_partial_downloads_and_groups_split_gguf_shards() {
        assert_eq!(
            classify_skippable_file("llama-3.gguf.part", 1024),
            Some(SkipReason::IncompleteDownload)
        );
        assert_eq!(
            classify_skippable_file("placeholder.safetensors", 0),
            Some(SkipReason::ZeroBytePlaceholder)
        );
        assert!(classify_skippable_file("llama-3.gguf", 4096).is_none());

        let s1 = parse_gguf_shard_filename("Qwen2.5-72B-00001-of-00002.gguf").unwrap();
        let s2 = parse_gguf_shard_filename("Qwen2.5-72B-00002-of-00002.gguf").unwrap();
        let stem = s1.stem.clone();
        let group = evaluate_gguf_shard_group(
            &stem,
            &[
                (
                    s1,
                    Some(GgufSplit {
                        no: 0,
                        count: 2,
                        tensors_count: Some(40),
                    }),
                    20,
                ),
                (
                    s2,
                    Some(GgufSplit {
                        no: 1,
                        count: 2,
                        tensors_count: Some(40),
                    }),
                    20,
                ),
            ],
        );
        assert!(group.complete);
        assert!(group.missing_shards.is_empty());
    }
}
