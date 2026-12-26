// =============================================================================
// File: crates/nexus-share/src/fit.rs
// Purpose: fit grades (plan row CSH-7): for a shared LoRA adapter and one of the person's own models, say how
//          well they fit, best first: Exact, Same weights (other format or quant), Compatible variant, Reported
//          working, Same family (untested), Unknown, Incompatible, each with a plain reason. Also the model
//          profile (what the file holds, architecture, family, layer shapes, digest) read from GGUF or safetensors
//          headers, and the `compat` block of `model` packages. A model that was split into several files is read
//          as one model (plan row CSH-59).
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
//   - CWE-400: hashing is optional and streamed; header reads go through tensors.rs caps; at most
//     `MAX_SPLIT_FILES` files are read as one model.
//   - CWE-22, CWE-59, CWE-345: the other files of a split model are named from the file's own name and a number, in
//     the same folder; links are not followed, and GGUF parts must each state the same count and their own place.
// Dependencies: serde, sha2, crate::lora, crate::lineage, crate::tensors.
// =============================================================================

//! Model profiles, fit grades and the `model` kind's `compat` block.

use std::collections::BTreeMap;
use std::io::Read;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::lineage::{Lineage, Source};
use crate::lora::{family_of, LoraCompat};
use crate::tensors::{
    base_layer_shapes, count_types, quant_name, read_gguf, read_safetensors, Header,
};

/// What a weights file holds. Only a whole model can be judged by a layer it lacks (PC finding CSH-PC-3b,
/// 2026-12-22: picture encoders and the second file of a split model were called models with "fewer layers").
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ModelRole {
    /// A whole model: one file, or all files of a split model read together.
    #[default]
    Whole,
    /// The picture or sound encoder that belongs to a text model (a projector, `mmproj-*.gguf`).
    Projector,
    /// A LoRA adapter saved as GGUF.
    Adapter,
    /// One file of a split model whose other files are not all beside it.
    Part {
        /// Its place, 1 for the first file.
        number: u32,
        /// How many files the model has.
        of: u32,
    },
}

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
    /// What the file holds.
    #[serde(default)]
    pub role: ModelRole,
    /// How many files were read together, when the model is split into several files.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub split_files: Option<u32>,
    /// How most of its weights are stored: a GGUF name such as `Q4_K_M`, or `F16`, `BF16`, `F32` (CSH-34).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quant: Option<String>,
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
    /// True when one file holds the whole model, so that the file's SHA-256 names the model.
    pub fn is_one_file(&self) -> bool {
        self.role == ModelRole::Whole && self.split_files.is_none()
    }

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

/// The digest of a model: the SHA-256 of its one file, or the SHA-256 over the sorted digests of its files.
fn digest_of(files: &[PathBuf]) -> Result<String, String> {
    let mut d = files
        .iter()
        .map(|f| sha256_file(f))
        .collect::<Result<Vec<_>, _>>()?;
    if d.len() == 1 {
        return Ok(d.remove(0));
    }
    d.sort();
    Ok(hex::encode(Sha256::digest(d.join("\n").as_bytes())))
}

/// Most files of one split model that are read together (the runtime's loader has the same limit).
pub const MAX_SPLIT_FILES: u32 = 4096;

/// True for a plain file.
///
/// # Security
/// lstat: a link or a special file in place of a model file is not opened (CWE-59).
fn is_plain(p: &Path) -> bool {
    std::fs::symlink_metadata(p).is_ok_and(|m| m.is_file())
}

/// The file name of one file of a split model, taken apart: `<name>-00001-of-00002.<extension>`, as `llama-gguf-split`
/// and the Hugging Face libraries write it.
///
/// Only the name is looked at: the files may be missing, and a GGUF header may say otherwise.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct SplitName {
    folder: PathBuf,
    name: String,
    /// How many files the model has.
    pub of: u32,
    extension: String,
    /// The place of this file, 1 for the first.
    pub number: u32,
}

impl SplitName {
    /// Takes the file name of `p` apart. `None` for any other name, for a "split" into one file and for more than
    /// [`MAX_SPLIT_FILES`] files.
    pub fn parse(p: &Path) -> Option<Self> {
        let (base, extension) = p.file_name()?.to_str()?.rsplit_once('.')?;
        let (rest, of) = base.rsplit_once("-of-")?;
        let (name, number) = rest.rsplit_once('-')?;
        let five_digits = |s: &str| -> Option<u32> {
            (s.len() == 5 && s.bytes().all(|b| b.is_ascii_digit())).then(|| s.parse().ok())?
        };
        let (number, of) = (five_digits(number)?, five_digits(of)?);
        // SECURITY: the count is capped before any file name is made from it (CWE-400).
        if name.is_empty() || !(2..=MAX_SPLIT_FILES).contains(&of) || !(1..=of).contains(&number) {
            return None;
        }
        Some(Self {
            folder: p.parent()?.to_path_buf(),
            name: name.into(),
            of,
            extension: extension.into(),
            number,
        })
    }

    /// The path of file `number` of the same model.
    ///
    /// # Security
    /// Made from this file's own name and a number, in the same folder; nothing is taken from a file's content
    /// (CWE-22).
    pub fn file(&self, number: u32) -> PathBuf {
        self.folder.join(format!(
            "{}-{number:05}-of-{:05}.{}",
            self.name, self.of, self.extension
        ))
    }

    /// The paths of all files of the model in order, or `None` when one of them is missing or is not a plain file.
    ///
    /// Stops at the first missing file, so the work is bounded by the files that exist (CWE-400).
    pub fn all_files(&self) -> Option<Vec<PathBuf>> {
        (1..=self.of)
            .map(|i| Some(self.file(i)).filter(|f| is_plain(f)))
            .collect()
    }
}

/// A whole number in GGUF metadata.
fn meta_u32(h: &Header, key: &str) -> Option<u32> {
    h.meta.get(key)?.parse().ok()
}

/// What a GGUF file holds, by its own metadata.
fn gguf_role(h: &Header) -> ModelRole {
    let is = |key: &str, value: &str| h.meta.get(key).is_some_and(|v| v == value);
    if is("general.type", "adapter") {
        return ModelRole::Adapter;
    }
    // llama.cpp writes picture and sound encoders with the architecture `clip` and `clip.*` keys.
    let encoder_key = [
        "clip.projector_type",
        "clip.has_vision_encoder",
        "clip.has_audio_encoder",
    ]
    .iter()
    .any(|k| h.meta.contains_key(*k));
    if is("general.architecture", "clip") || is("general.type", "mmproj") || encoder_key {
        return ModelRole::Projector;
    }
    ModelRole::Whole
}

/// A GGUF model as read from one file, or from all files of a split model.
struct GgufModel {
    /// The header that names the model (the first file's).
    head: Header,
    layers: BTreeMap<String, (u64, u64)>,
    role: ModelRole,
    files: Vec<PathBuf>,
    /// Number of weights per stored type.
    types: BTreeMap<String, u64>,
}

/// Reads the headers of all files of the split model that `g` belongs to.
///
/// `None` when a file is missing or is not a plain file, or when the files do not belong together.
///
/// # Security
/// Each part must state the same count and its own place, and no layer may appear twice, so a file of another model
/// cannot lend its layers (CWE-345). The runtime's loader has the same rules.
fn read_split_gguf(g: &Path, of: u32) -> Option<GgufModel> {
    let files = SplitName::parse(g).filter(|n| n.of == of)?.all_files()?;
    let mut head = None;
    let mut layers = BTreeMap::new();
    let mut types = BTreeMap::new();
    for (i, f) in files.iter().enumerate() {
        let h = read_gguf(f).ok()?;
        if meta_u32(&h, "split.count") != Some(of)
            || meta_u32(&h, "split.no") != u32::try_from(i).ok()
        {
            return None;
        }
        let part = base_layer_shapes(&h);
        let expected = layers.len() + part.len();
        layers.extend(part);
        if layers.len() != expected {
            return None;
        }
        count_types(&h, &mut types);
        head.get_or_insert(h);
    }
    let head = head?;
    Some(GgufModel {
        types,
        role: gguf_role(&head),
        head,
        layers,
        files,
    })
}

/// Reads one GGUF file, together with the other files of the same model when it is a part of a split one.
///
/// # Errors
/// Reader errors of `g` itself. A part whose other files cannot be read is not an error: the answer then says which
/// part it is.
fn read_gguf_model(g: &Path) -> Result<GgufModel, String> {
    let head = read_gguf(g)?;
    let role = match meta_u32(&head, "split.count") {
        Some(of) if of > 1 => {
            if let Some(whole) = read_split_gguf(g, of) {
                return Ok(whole);
            }
            let number = meta_u32(&head, "split.no").unwrap_or(0).saturating_add(1);
            ModelRole::Part { number, of }
        }
        _ => gguf_role(&head),
    };
    let mut types = BTreeMap::new();
    count_types(&head, &mut types);
    Ok(GgufModel {
        types,
        layers: base_layer_shapes(&head),
        head,
        role,
        files: vec![g.to_path_buf()],
    })
}

/// The one GGUF model of a folder: a single file, or a complete split model. Picture and sound encoders beside a
/// model belong to it and are left out.
///
/// # Errors
/// `several_gguf`, `split_incomplete`, reader errors.
fn folder_gguf(ggufs: &[PathBuf]) -> Result<GgufModel, String> {
    // The files of one split model count once, by the name of its first file.
    let mut firsts: Vec<PathBuf> = ggufs
        .iter()
        .map(|g| SplitName::parse(g).map_or_else(|| g.clone(), |n| n.file(1)))
        .collect();
    firsts.sort();
    firsts.dedup();
    // SECURITY: a folder with many models is refused before their headers are read (CWE-400).
    if firsts.len() > 8 {
        return Err("several_gguf".into());
    }
    let mut models = Vec::new();
    for f in &firsts {
        // The folder has a later file of a split model but not its first one.
        if !is_plain(f) {
            return Err("split_incomplete".into());
        }
        let m = read_gguf_model(f)?;
        // A folder is shared and judged as one model, so all of the model must be in it.
        if matches!(m.role, ModelRole::Part { .. }) {
            return Err("split_incomplete".into());
        }
        models.push(m);
    }
    // SECURITY: every GGUF file must have been read as part of a model. Files that are only NAMED like a split one
    // are models of their own, and none of them may pass unseen (CWE-345).
    if models.iter().map(|m| m.files.len()).sum::<usize>() != ggufs.len() {
        return Err("several_gguf".into());
    }
    if models.len() > 1 {
        models.retain(|m| m.role != ModelRole::Projector);
    }
    if models.len() != 1 {
        return Err("several_gguf".into());
    }
    Ok(models.remove(0))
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

/// Reads a model's profile from a `.gguf` file (or any single file with the GGUF magic, such as an Ollama blob), a
/// `.safetensors` file, or a folder with one GGUF model or safetensors shards.
///
/// One file of a split model stands for the whole model when all its files are beside it; otherwise the profile's
/// role says which part it is. In a folder, the picture or sound encoder beside a GGUF model is left out, and a
/// safetensors model that lacks some of its shards has the role of a part.
///
/// `hash = true` also computes the weights digest (slow for big models: the caller should cache it).
///
/// # Errors
/// `no_weights`, `several_gguf`, `split_incomplete` (a folder without all files of a split GGUF model), reader
/// errors.
pub fn profile_model(path: &Path, hash: bool) -> Result<ModelProfile, String> {
    let mut p = ModelProfile::default();
    let mut files: Vec<PathBuf> = if path.is_dir() {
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
    let ggufs: Vec<PathBuf> = files
        .iter()
        .filter(|f| single_gguf || f.to_string_lossy().to_ascii_lowercase().ends_with(".gguf"))
        .cloned()
        .collect();
    if let Some(first) = ggufs.first() {
        let m = if path.is_dir() {
            folder_gguf(&ggufs)?
        } else {
            read_gguf_model(first)?
        };
        p.format = "gguf".into();
        p.architecture = m.head.meta.get("general.architecture").cloned();
        p.name = m.head.meta.get("general.name").cloned();
        p.layers = m.layers;
        p.role = m.role;
        p.quant = quant_name(&m.types, meta_u32(&m.head, "general.file_type"));
        p.split_files = (m.files.len() > 1).then_some(m.files.len() as u32);
        if hash {
            p.sha256 = Some(digest_of(&m.files)?);
        }
    } else {
        // Shards of a safetensors model: the names say so, the headers do not. Each model is looked at once.
        let mut shards: BTreeMap<PathBuf, SplitName> = BTreeMap::new();
        for n in files.iter().filter_map(|f| SplitName::parse(f)) {
            shards.entry(n.file(1)).or_insert(n);
        }
        for n in shards.into_values() {
            match n.all_files() {
                None => {
                    p.role = ModelRole::Part {
                        number: n.number,
                        of: n.of,
                    };
                    break;
                }
                // One shard named by the caller stands for the whole model; a folder already lists them all.
                Some(all) if !path.is_dir() => files = all,
                Some(_) => {}
            }
        }
        let sts: Vec<PathBuf> = files
            .into_iter()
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
        p.split_files = (sts.len() > 1).then_some(sts.len() as u32);
        let mut types = BTreeMap::new();
        for s in &sts {
            let h = read_safetensors(s)?;
            p.layers.extend(base_layer_shapes(&h));
            count_types(&h, &mut types);
        }
        p.quant = quant_name(&types, None);
        if hash {
            p.sha256 = Some(digest_of(&sts)?);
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
/// Only for a file that holds a whole model, or for an encoder; a part of a split model is not judged by what it
/// lacks (see [`grade`]).
///
/// Fused or differently built attention cannot take an adapter trained on separate q/k/v layers, so the grade stays
/// Incompatible; the reason only says which case it is (PC finding CSH-PC-2: 23 library models had no
/// `blk.0.attn_k`).
fn missing_reason(model: &ModelProfile, name: &str) -> String {
    if model.role == ModelRole::Projector {
        return format!(
            "this file is the picture or sound encoder that goes with a model, not the model itself; this adapter changes {name}"
        );
    }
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
        let last = model
            .layers
            .keys()
            .filter_map(|k| {
                k.strip_prefix("blk.")?
                    .split_once('.')?
                    .0
                    .parse::<u32>()
                    .ok()
            })
            .max();
        return match (last, idx.parse::<u32>()) {
            (None, _) => format!(
                "the model has no numbered blocks (it is another kind of model); this adapter changes {name}"
            ),
            (Some(last), Ok(i)) if i > last => format!(
                "the model has no block {idx} (its last block is {last}); this adapter changes {name}"
            ),
            _ => format!(
                "block {idx} of the model has no layer that an adapter could change; this adapter changes {name}"
            ),
        };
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

/// The sizes (inputs, outputs) of the model's layer or layers that the adapter calls `name`, when both keep the same
/// weights under different names.
///
/// Phi-3, Phi-4 and GLM-4 fuse query, key and value into one matrix, and the two halves of the feed-forward input into
/// another. Hugging Face calls them `self_attn.qkv_proj` and `mlp.gate_up_proj`, llama.cpp `attn_qkv` and `ffn_up`, and
/// a file made by NEXUS keeps the parts apart. The runtime splits such an adapter at the model's own sizes
/// (`adapter_bind.rs`), which is exact because the rows of the fused matrix are the rows of its parts, one after the
/// other. This is only the naming side of it: `normalize_target` stays as it is, because the names it gives are part of
/// every signed `compat` block.
///
/// `None` when the name is no fused layer or the model has nothing for it.
fn fused_sizes(model: &ModelProfile, name: &str) -> Option<(u64, u64)> {
    let get = |n: &str| model.layers.get(n).copied();
    let numbered = |i: &str| !i.is_empty() && i.bytes().all(|b| b.is_ascii_digit());
    // `blk.N.<part>` (llama.cpp) or `<...>layers.N.<part>` (Hugging Face).
    let (block, part) = match name.strip_prefix("blk.") {
        Some(rest) => rest.split_once('.')?,
        None => name.split_once("layers.")?.1.split_once('.')?,
    };
    if !numbered(block) {
        return None;
    }
    // Several layers stand for the fused one when they have the same inputs; their outputs add up.
    let sum = |parts: &[&str]| -> Option<(u64, u64)> {
        let mut all = parts.iter().map(|p| get(&format!("blk.{block}.{p}")));
        let (inputs, mut outputs) = all.next()??;
        for next in all {
            let (i, o) = next?;
            if i != inputs {
                return None;
            }
            outputs = outputs.checked_add(o)?;
        }
        Some((inputs, outputs))
    };
    let gate = format!("blk.{block}.ffn_gate");
    match part {
        "self_attn.qkv_proj" | "attn_qkv" => get(&format!("blk.{block}.attn_qkv"))
            .or_else(|| get(&format!("model.layers.{block}.self_attn.qkv_proj")))
            .or_else(|| sum(&["attn_q", "attn_k", "attn_v"])),
        // llama.cpp calls the fused matrix `ffn_up`; a model that also has `ffn_gate` keeps the parts apart.
        "mlp.gate_up_proj" if get(&gate).is_none() => get(&format!("blk.{block}.ffn_up")),
        "mlp.gate_up_proj" => sum(&["ffn_gate", "ffn_up"]),
        "ffn_up" => get(&format!("model.layers.{block}.mlp.gate_up_proj")).or_else(|| {
            // Only these families fuse the two, so a wide `ffn_up` for any other model stays a mismatch.
            matches!(model.family.as_deref(), Some("phi3" | "glm4"))
                .then(|| sum(&["ffn_gate", "ffn_up"]))
                .flatten()
        }),
        _ => None,
    }
}

/// Grades `adapter` against `model`.
///
/// `trusted` decides which lineage sources count for "same weights" (e.g. only NEXUS's own conversions and model
/// cards, not unknown publishers).
///
/// A file that is itself an adapter never fits. A split model whose files are not all there is `Unknown` whatever
/// layers were seen, unless a layer that was seen has other sizes: the missing files could hold anything, and such a
/// model cannot be loaded to apply an adapter to it.
pub fn grade(
    adapter: &LoraCompat,
    model: &ModelProfile,
    lineage: &Lineage,
    reports: Option<Reports>,
    trusted: impl Fn(&Source) -> bool,
) -> Fit {
    if model.role == ModelRole::Adapter {
        return fit(
            Grade::Incompatible,
            "this file is itself a LoRA adapter, not a model",
        );
    }
    // 1. Shapes: the strongest evidence. Every changed layer must exist with the same sizes.
    let shapes_known = !model.layers.is_empty();
    if shapes_known {
        for t in &adapter.targets {
            if fused_sizes(model, &t.name) == Some((t.input, t.output)) {
                continue;
            }
            match model.layers.get(&t.name) {
                // The layer may be in one of the files that are not here.
                None if matches!(model.role, ModelRole::Part { .. }) => {}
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
    if let ModelRole::Part { of, .. } = model.role {
        return fit(
            Grade::Unknown,
            format!(
                "this model is split into {of} files and they are not all in its folder, so its layers cannot be checked"
            ),
        );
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

    /// CSH-60: the same fused layer has three names. Real sizes of Phi-3-mini: 3,072 wide, 3 x 3,072 for q, k and v,
    /// 2 x 8,192 for gate and up.
    #[test]
    fn fused_layers_are_the_same_layer_under_every_name() {
        let model = |family: &str, layers: &[(&str, u64, u64)]| ModelProfile {
            format: "gguf".into(),
            family: Some(family.into()),
            layers: layers
                .iter()
                .map(|(n, i, o)| (n.to_string(), (*i, *o)))
                .collect(),
            ..Default::default()
        };
        let one_layer = |name: &str, input: u64, output: u64| {
            let mut a = adapter(None);
            a.targets = vec![Target {
                name: name.into(),
                input,
                output,
            }];
            a
        };
        let hf = model(
            "phi3",
            &[
                ("model.layers.0.self_attn.qkv_proj", 3072, 9216),
                ("model.layers.0.mlp.gate_up_proj", 3072, 16384),
            ],
        );
        let llama_cpp = model(
            "phi3",
            &[
                ("blk.0.attn_qkv", 3072, 9216),
                ("blk.0.ffn_up", 3072, 16384),
            ],
        );
        let parts = [
            ("blk.0.attn_q", 3072, 3072),
            ("blk.0.attn_k", 3072, 3072),
            ("blk.0.attn_v", 3072, 3072),
            ("blk.0.ffn_gate", 3072, 8192),
            ("blk.0.ffn_up", 3072, 8192),
        ];
        let split = model("phi3", &parts);
        let g = |a: &LoraCompat, m: &ModelProfile| {
            grade(a, m, &Lineage::default(), None, |_| true).grade
        };
        for (name, input, output) in [
            ("model.layers.0.self_attn.qkv_proj", 3072, 9216),
            ("model.layers.0.mlp.gate_up_proj", 3072, 16384),
            ("blk.0.attn_qkv", 3072, 9216),
            ("blk.0.ffn_up", 3072, 16384),
        ] {
            for (m, is) in [(&hf, "hf"), (&llama_cpp, "llama.cpp"), (&split, "split")] {
                let ok = one_layer(name, input, output);
                assert_eq!(g(&ok, m), Grade::CompatibleVariant, "{name} on {is}");
                // SECURITY: the names alone never fit; one row or input more is another layer.
                for bad in [
                    one_layer(name, input, output + 1),
                    one_layer(name, input + 1, output),
                    one_layer(&name.replace('0', "1"), input, output),
                ] {
                    assert_eq!(g(&bad, m), Grade::Incompatible, "{name} on {is}");
                }
            }
        }
        // A family that never fuses the two halves: a twice as wide `ffn_up` is a mistake, not a fused layer.
        let llama = model("llama", &parts);
        assert_eq!(
            g(&one_layer("blk.0.ffn_up", 3072, 16384), &llama),
            Grade::Incompatible
        );
        assert_eq!(
            g(&one_layer("blk.0.ffn_up", 3072, 8192), &llama),
            Grade::CompatibleVariant
        );
        // Parts with different inputs are not one matrix.
        let mut odd = split.clone();
        odd.layers.insert("blk.0.attn_k".into(), (1024, 3072));
        assert_eq!(
            g(&one_layer("blk.0.attn_qkv", 3072, 9216), &odd),
            Grade::Incompatible
        );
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
        // A block beyond the last one, a block that the model skips, and a model without numbered blocks.
        let short = {
            let mut far = adapter(None);
            far.targets[0].name = "blk.40.attn_q".into();
            let m = with(&["blk.0.attn_q", "blk.27.attn_q"]);
            grade(&far, &m, &g, None, all).reason
        };
        assert!(
            short.contains("no block 40 (its last block is 27)"),
            "{short}"
        );
        assert!(r(&with(&["blk.1.ffn_up"])).contains("block 0 of the model has no layer"));
        assert!(r(&with(&["token_embd"])).contains("no numbered blocks"));
        assert!(r(&with(&["blk.0.ssm_in", "blk.0.ssm_out"])).contains("no attn_q layers at all"));
    }

    /// An empty scratch folder for one test.
    fn scratch(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("nexus_share_fit_{tag}_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    /// Writes file `number` of a GGUF model split into `of` files, with one 64x64 layer in each named block.
    fn write_part(d: &Path, stem: &str, number: u16, of: u16, blocks: &[u32]) -> PathBuf {
        let names: Vec<String> = blocks
            .iter()
            .map(|b| format!("blk.{b}.attn_q.weight"))
            .collect();
        let tensors: Vec<(&str, Vec<u64>)> =
            names.iter().map(|n| (n.as_str(), vec![64, 64])).collect();
        // Only the first file names the model, as `llama-gguf-split` writes it.
        let about: &[(&str, &str)] = if number == 1 {
            &[
                ("general.architecture", "qwen2"),
                ("general.name", "Big One"),
            ]
        } else {
            &[]
        };
        let p = d.join(format!("{stem}-{number:05}-of-{of:05}.gguf"));
        let place = [("split.no", number - 1), ("split.count", of)];
        std::fs::write(
            &p,
            crate::tensors::testgguf::gguf_u16(about, &[], &place, &tensors),
        )
        .unwrap();
        p
    }

    /// An adapter that changes `attn_q` of the given blocks.
    fn adapter_for(blocks: &[u32], size: u64) -> LoraCompat {
        let mut a = adapter(None);
        a.targets = blocks
            .iter()
            .map(|b| Target {
                name: format!("blk.{b}.attn_q"),
                input: size,
                output: size,
            })
            .collect();
        a
    }

    fn judge(a: &LoraCompat, m: &ModelProfile) -> Fit {
        grade(a, m, &Lineage::default(), None, |_: &Source| true)
    }

    #[test]
    fn an_encoder_and_an_adapter_file_are_named_as_what_they_are() {
        use crate::tensors::testgguf::gguf;
        let d = scratch("roles");
        let encoder = d.join("mmproj-F16.gguf");
        std::fs::write(
            &encoder,
            gguf(
                &[
                    ("general.architecture", "clip"),
                    ("clip.projector_type", "gemma3"),
                ],
                &[],
                &[("v.blk.0.attn_q.weight", vec![64, 64])],
            ),
        )
        .unwrap();
        let p = profile_model(&encoder, false).unwrap();
        assert_eq!(p.role, ModelRole::Projector);
        let f = judge(&adapter_for(&[0], 64), &p);
        assert_eq!(f.grade, Grade::Incompatible);
        assert!(
            f.reason.contains("picture or sound encoder"),
            "{}",
            f.reason
        );

        let lora = d.join("lora.gguf");
        std::fs::write(
            &lora,
            gguf(
                &[
                    ("general.architecture", "qwen2"),
                    ("general.type", "adapter"),
                    ("adapter.type", "lora"),
                ],
                &[],
                &[("blk.0.attn_q.weight.lora_a", vec![64, 8])],
            ),
        )
        .unwrap();
        let p = profile_model(&lora, false).unwrap();
        assert_eq!(p.role, ModelRole::Adapter);
        let f = judge(&adapter_for(&[0], 64), &p);
        assert_eq!(f.grade, Grade::Incompatible, "an adapter is no model");
        assert!(f.reason.contains("itself a LoRA adapter"), "{}", f.reason);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_complete_split_model_is_one_model_from_any_of_its_files() {
        let d = scratch("split");
        let one = write_part(&d, "Big", 1, 3, &[0, 1]);
        let two = write_part(&d, "Big", 2, 3, &[2]);
        let three = write_part(&d, "Big", 3, 3, &[3]);
        let first = profile_model(&one, true).unwrap();
        assert_eq!((first.role, first.split_files), (ModelRole::Whole, Some(3)));
        assert_eq!(first.name.as_deref(), Some("Big One"));
        assert_eq!(first.layers.len(), 4);
        assert!(!first.is_one_file());
        for other in [&two, &three, &d] {
            let p = profile_model(other, true).unwrap();
            assert_eq!(p, first, "{other:?} is the same model");
        }
        // An adapter that needs layers of different files fits, one that needs a block beyond the last does not.
        let f = judge(&adapter_for(&[0, 3], 64), &first);
        assert_eq!(f.grade, Grade::CompatibleVariant, "{}", f.reason);
        let f = judge(&adapter_for(&[0, 4], 64), &first);
        assert_eq!(f.grade, Grade::Incompatible);
        assert!(f.reason.contains("its last block is 3"), "{}", f.reason);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_part_without_the_others_is_unknown_not_a_smaller_model() {
        let d = scratch("part");
        let two = write_part(&d, "Big", 2, 2, &[2, 3]);
        let p = profile_model(&two, false).unwrap();
        assert_eq!(p.role, ModelRole::Part { number: 2, of: 2 });
        for blocks in [&[0u32][..], &[2], &[0, 3]] {
            let f = judge(&adapter_for(blocks, 64), &p);
            assert_eq!(f.grade, Grade::Unknown, "{blocks:?}: {}", f.reason);
            assert!(f.reason.contains("split into 2 files"), "{}", f.reason);
            assert!(!f.one_click);
        }
        // A layer that is there with other sizes still decides.
        let f = judge(&adapter_for(&[0, 2], 128), &p);
        assert_eq!(f.grade, Grade::Incompatible, "{}", f.reason);
        // The missing file arrives: the same path is now the whole model.
        write_part(&d, "Big", 1, 2, &[0, 1]);
        assert_eq!(profile_model(&two, false).unwrap().role, ModelRole::Whole);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn files_that_do_not_belong_together_are_not_read_as_one_model() {
        // SECURITY: a file of another model beside a part must not lend its layers (CWE-345).
        let part = ModelRole::Part { number: 1, of: 2 };
        let role = |d: &Path| {
            profile_model(&d.join("Big-00001-of-00002.gguf"), false)
                .unwrap()
                .role
        };
        let d = scratch("foreign");
        write_part(&d, "Big", 1, 2, &[0]);
        let second = d.join("Big-00002-of-00002.gguf");
        // It says it is the first file, or a file of a model with another count.
        for (number, of) in [(1, 2), (2, 3)] {
            let other = write_part(&d, "Other", number, of, &[1]);
            std::fs::rename(&other, &second).unwrap();
            assert_eq!(role(&d), part, "stated place {number} of {of}");
        }
        // It repeats a layer of the first file.
        write_part(&d, "Big", 2, 2, &[0, 1]);
        assert_eq!(role(&d), part, "a layer twice");
        // It is not a model file at all.
        std::fs::write(&second, b"not a model").unwrap();
        assert_eq!(role(&d), part, "unreadable");
        write_part(&d, "Big", 2, 2, &[1]);
        assert_eq!(role(&d), ModelRole::Whole, "the right file");
        // SECURITY: a link in place of a part is not followed (CWE-59).
        #[cfg(unix)]
        {
            let real = d.join("elsewhere.gguf");
            std::fs::rename(&second, &real).unwrap();
            std::os::unix::fs::symlink(&real, &second).unwrap();
            assert_eq!(role(&d), part, "a link");
        }
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_folder_holds_one_model_and_maybe_its_encoder() {
        use crate::tensors::testgguf::gguf;
        let d = scratch("folder");
        let encoder = gguf(
            &[("general.architecture", "clip")],
            &[],
            &[("v.blk.0.attn_q.weight", vec![64, 64])],
        );
        let model = gguf(
            &[("general.architecture", "qwen2")],
            &[],
            &[("blk.0.attn_q.weight", vec![64, 64])],
        );
        // The encoder alone is what it is; beside its model it is left out.
        std::fs::write(d.join("mmproj.gguf"), &encoder).unwrap();
        assert_eq!(profile_model(&d, false).unwrap().role, ModelRole::Projector);
        std::fs::write(d.join("model.gguf"), &model).unwrap();
        let p = profile_model(&d, true).unwrap();
        assert_eq!((p.role, p.split_files), (ModelRole::Whole, None));
        assert_eq!(p.family.as_deref(), Some("qwen2"));
        assert_eq!(
            p.sha256,
            Some(sha256_file(&d.join("model.gguf")).unwrap()),
            "the digest names the model file only"
        );
        // A second model, or files that are only named like a split one, are several models.
        std::fs::write(d.join("other.gguf"), &model).unwrap();
        assert_eq!(profile_model(&d, false).unwrap_err(), "several_gguf");
        std::fs::remove_file(d.join("other.gguf")).unwrap();
        std::fs::remove_file(d.join("model.gguf")).unwrap();
        std::fs::write(d.join("a-00001-of-00002.gguf"), &model).unwrap();
        std::fs::write(d.join("a-00002-of-00002.gguf"), &model).unwrap();
        assert_eq!(profile_model(&d, false).unwrap_err(), "several_gguf");
        let _ = std::fs::remove_dir_all(&d);

        // A split model must be complete, whichever file is missing.
        for missing in [1, 2] {
            let d = scratch("folder_split");
            write_part(&d, "Big", 1, 2, &[0]);
            write_part(&d, "Big", 2, 2, &[1]);
            assert_eq!(profile_model(&d, false).unwrap().split_files, Some(2));
            std::fs::remove_file(d.join(format!("Big-0000{missing}-of-00002.gguf"))).unwrap();
            assert_eq!(
                profile_model(&d, false).unwrap_err(),
                "split_incomplete",
                "file {missing} missing"
            );
            let _ = std::fs::remove_dir_all(&d);
        }
    }

    #[test]
    fn safetensors_shards_are_one_model() {
        let d = scratch("shards");
        // A safetensors file: header length, then a JSON header; the sizes there are (out, in).
        let shard = |block: u32| {
            let h = format!(
                r#"{{"model.layers.{block}.self_attn.q_proj.weight":{{"dtype":"F32","shape":[1,1],"data_offsets":[0,4]}}}}"#
            );
            let mut b = (h.len() as u64).to_le_bytes().to_vec();
            b.extend_from_slice(h.as_bytes());
            b.extend_from_slice(&[0u8; 4]);
            b
        };
        let one = d.join("model-00001-of-00002.safetensors");
        let two = d.join("model-00002-of-00002.safetensors");
        std::fs::write(&two, shard(1)).unwrap();
        let part = ModelRole::Part { number: 2, of: 2 };
        assert_eq!(profile_model(&two, false).unwrap().role, part);
        assert_eq!(profile_model(&d, false).unwrap().role, part, "the folder");
        std::fs::write(&one, shard(0)).unwrap();
        let whole = profile_model(&d, true).unwrap();
        assert_eq!((whole.role, whole.split_files), (ModelRole::Whole, Some(2)));
        assert_eq!(whole.layers.len(), 2);
        assert_eq!(profile_model(&one, true).unwrap(), whole);
        assert_eq!(profile_model(&two, true).unwrap(), whole);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn split_file_names_are_parsed_strictly() {
        let n = SplitName::parse(Path::new("m/M-Q4_K_M-00002-of-00009.gguf")).unwrap();
        assert_eq!((n.number, n.of), (2, 9));
        assert_eq!(n.file(1), Path::new("m/M-Q4_K_M-00001-of-00009.gguf"));
        // Only the last dots and dashes count; a name with a dot keeps it.
        let n = SplitName::parse(Path::new("model.fp16-00001-of-00002.safetensors")).unwrap();
        assert_eq!(
            n.file(2),
            Path::new("model.fp16-00002-of-00002.safetensors")
        );
        for bad in [
            "model.gguf",
            "x-00000-of-00009.gguf",
            "x-00010-of-00009.gguf",
            "x-00001-of-00001.gguf",
            "x-00001-of-04097.gguf",
            "x-0001-of-0002.gguf",
            "x-+0001-of-00002.gguf",
            "-00001-of-00002.gguf",
            "x-00001-of-00002",
            "model-00001-of-00002.fp16.safetensors",
        ] {
            assert_eq!(SplitName::parse(Path::new(bad)), None, "{bad}");
        }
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
