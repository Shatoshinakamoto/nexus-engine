// =============================================================================
// File: crates/nexus-runtime/src/metadata_hygiene.rs
// Purpose: Producer metadata hygiene (`UNX-SEC-20`, P9, `UNX-SR-25`): strip
//          or hash the fields that name folders, captions, prompts, people
//          or machines before packing or export.
// Inputs:  A producer-metadata map (the mergekit card, GGUF general.*,
//          kohya ss_*, ComfyUI prompt/workflow keys, training configs).
// Outputs: The sanitized map with every local-detail field stripped or
//          hashed, and a report naming what was changed.
// Trust boundary: Producer metadata is untrusted input that can name local
//          folders, captions, prompts, people and machines. It is sanitized
//          before it is packed or exported, so no local detail leaves the
//          machine (`UNX-SR-25`, `CWE-200`).
// Security controls:
//   - UNX-SR-25: producer metadata that names folders, captions, prompts,
//     people or machines is stripped or hashed before packing or export.
//   - CWE-200: the sanitized map carries no local path, caption, prompt or
//     person name; folder/machine fields are replaced with a content
//     digest, caption/prompt/person fields are stripped.
// Dependencies: `serde`, `sha2`, `std::collections`.
// =============================================================================

//! `UNX-SEC-20`: producer metadata hygiene (`UNX-SR-25`) - the fields that
//! name folders, captions, prompts, people or machines are stripped or
//! hashed before a model or corpus is packed or exported, so no local
//! detail leaves the machine.
//!
//! The `UNX-SR-25` row names the producer-metadata fields - `ss_dataset_dirs`,
//! `ss_datasets`, `ss_tag_frequency`, `ss_training_comment`,
//! `quantize.imatrix.file`, the ComfyUI `prompt` and workflow keys, the RVC
//! `author` field, the mergekit card and `mergekit_config.yml` model paths,
//! dataset and output paths in training configurations, and GGUF
//! `general.source.*` values that are local paths. This module classifies
//! each field and applies the hygiene rule: a **folder/machine** field is
//! replaced with a content digest (the field stays, no local detail), and a
//! **caption/prompt/person** field is **stripped** (removed entirely).

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

/// What a sensitive metadata field names, and the hygiene action it gets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SensitiveKind {
    /// A local folder or path (`ss_dataset_dirs`, `quantize.imatrix.file`,
    /// model paths, `general.source.*`): hashed, the digest stays.
    Folder,
    /// A local machine name or host: hashed.
    Machine,
    /// A caption or tag: stripped.
    Caption,
    /// A prompt: stripped.
    Prompt,
    /// A person's name: stripped.
    Person,
}

impl SensitiveKind {
    /// The hygiene action for this kind: folder/machine fields are
    /// **hashed**, caption/prompt/person fields are **stripped**.
    pub fn action(self) -> HygieneAction {
        match self {
            Self::Folder | Self::Machine => HygieneAction::Hash,
            Self::Caption | Self::Prompt | Self::Person => HygieneAction::Strip,
        }
    }
}

/// The hygiene action applied to one field.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum HygieneAction {
    /// The field is removed entirely.
    Strip,
    /// The field is replaced with a content digest of its value.
    Hash,
}

/// The sensitive producer-metadata fields (`UNX-SR-25`) and the kind of
/// local detail each one names.
pub fn sensitive_fields() -> &'static [(&'static str, SensitiveKind)] {
    &[
        ("ss_dataset_dirs", SensitiveKind::Folder),
        ("ss_datasets", SensitiveKind::Folder),
        ("ss_tag_frequency", SensitiveKind::Caption),
        ("ss_training_comment", SensitiveKind::Caption),
        ("quantize.imatrix.file", SensitiveKind::Folder),
        ("quantize.imatrix", SensitiveKind::Folder),
        ("prompt", SensitiveKind::Prompt),
        ("prompt_text", SensitiveKind::Prompt),
        ("workflow", SensitiveKind::Prompt),
        ("author", SensitiveKind::Person),
        ("general.source", SensitiveKind::Machine),
        ("general.source.name", SensitiveKind::Machine),
        ("general.source.url", SensitiveKind::Machine),
        ("mergekit_config", SensitiveKind::Folder),
        ("merged_from", SensitiveKind::Folder),
        ("base_model", SensitiveKind::Folder),
        ("dataset_path", SensitiveKind::Folder),
        ("output_path", SensitiveKind::Folder),
        ("caption", SensitiveKind::Caption),
        ("captions", SensitiveKind::Caption),
    ]
}

/// The class of a metadata key, or `None` when it is not a sensitive
/// producer-metadata field.
pub fn classify_key(key: &str) -> Option<SensitiveKind> {
    sensitive_fields()
        .iter()
        .find(|(k, _)| *k == key)
        .map(|(_, k)| *k)
}

/// True when a key is a sensitive producer-metadata field.
pub fn is_sensitive_key(key: &str) -> bool {
    classify_key(key).is_some()
}

/// The content digest of a value (sha256 hex).
pub fn digest_value(value: &str) -> String {
    format!("{:x}", Sha256::digest(value.as_bytes()))
}

/// One field's hygiene result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FieldHygiene {
    /// The field that was changed.
    pub key: String,
    /// The action applied.
    pub action: HygieneAction,
}

/// The result of sanitizing one metadata map.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SanitizeReport {
    /// The sanitized map (sensitive fields stripped or hashed).
    pub clean: BTreeMap<String, String>,
    /// The fields stripped, in key order.
    pub stripped: Vec<String>,
    /// The fields hashed, in key order.
    pub hashed: Vec<String>,
}

/// Sanitizes one metadata map: every sensitive field is stripped or
/// hashed, so no local detail remains. Non-sensitive fields are kept.
pub fn sanitize_metadata(map: &BTreeMap<String, String>) -> SanitizeReport {
    let mut clean = BTreeMap::new();
    let mut stripped = Vec::new();
    let mut hashed = Vec::new();
    for (key, value) in map {
        match classify_key(key) {
            None => {
                clean.insert(key.clone(), value.clone());
            }
            Some(kind) => {
                if kind.action() == HygieneAction::Strip {
                    stripped.push(key.clone());
                } else {
                    // Folder/machine: replace with a digest, keep the field.
                    clean.insert(key.clone(), digest_value(value));
                    hashed.push(key.clone());
                }
            }
        }
    }
    SanitizeReport { clean, stripped, hashed }
}

/// True when the sanitized map still contains any of the original local
/// detail values (the hygiene acceptance: no local detail left).
pub fn has_local_detail(clean: &BTreeMap<String, String>, original: &BTreeMap<String, String>) -> bool {
    original.iter().any(|(k, v)| {
        if !is_sensitive_key(k) {
            return false;
        }
        clean.get(k).map(|c| c == v).unwrap_or(false)
    })
}

/// One file's metadata in a corpus being packed or exported.
pub type CorpusFile = BTreeMap<String, String>;

/// The sanitized corpus: every file's metadata sanitized, plus the report.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SanitizedCorpus {
    /// The sanitized files, keyed by file name.
    pub files: BTreeMap<String, CorpusFile>,
    /// The total fields stripped across the corpus.
    pub stripped: usize,
    /// The total fields hashed across the corpus.
    pub hashed: usize,
    /// True when no local detail remains in any file (`UNX-SEC-20`).
    pub no_local_detail: bool,
}

/// Sanitizes a whole corpus before packing or export: every file's
/// metadata is sanitized, and the report says whether any local detail
/// remains.
pub fn sanitize_corpus(files: &BTreeMap<String, CorpusFile>) -> SanitizedCorpus {
    let mut sanitized_files = BTreeMap::new();
    let mut stripped = 0;
    let mut hashed = 0;
    let mut no_local_detail = true;
    for (name, file) in files {
        let report = sanitize_metadata(file);
        stripped += report.stripped.len();
        hashed += report.hashed.len();
        if has_local_detail(&report.clean, file) {
            no_local_detail = false;
        }
        sanitized_files.insert(name.clone(), report.clean);
    }
    SanitizedCorpus {
        files: sanitized_files,
        stripped,
        hashed,
        no_local_detail,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn map(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
        pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect()
    }

    #[test]
    fn a_folder_field_is_hashed_not_stripped() {
        let original = map(&[("ss_dataset_dirs", "/home/user/data/set-a"), ("steps", "3000")]);
        let report = sanitize_metadata(&original);
        // The folder field stays, replaced by a digest.
        assert!(report.clean.contains_key("ss_dataset_dirs"));
        assert_ne!(report.clean["ss_dataset_dirs"], "/home/user/data/set-a");
        assert_eq!(report.clean["ss_dataset_dirs"], digest_value("/home/user/data/set-a"));
        assert_eq!(report.hashed, vec!["ss_dataset_dirs".to_string()]);
        // A non-sensitive field is kept.
        assert_eq!(report.clean["steps"], "3000");
    }

    #[test]
    fn a_caption_or_prompt_field_is_stripped() {
        let original = map(&[
            ("prompt", "a cat on a mat, ultra detailed"),
            ("ss_training_comment", "my private caption set"),
            ("steps", "3000"),
        ]);
        let report = sanitize_metadata(&original);
        // The prompt and caption fields are removed entirely.
        assert!(!report.clean.contains_key("prompt"));
        assert!(!report.clean.contains_key("ss_training_comment"));
        assert_eq!(report.stripped, vec!["prompt".to_string(), "ss_training_comment".to_string()]);
        assert!(report.hashed.is_empty());
        assert_eq!(report.clean["steps"], "3000");
    }

    #[test]
    fn the_acceptance_corpus_leaves_no_local_detail() {
        // The acceptance: corpus files with `ss_dataset_dirs`,
        // `quantize.imatrix.file` and ComfyUI `prompt` keys are packed and
        // exported with no local detail left.
        let corpus: BTreeMap<String, CorpusFile> = [
            (
                "kohya-lora.safetensors".to_string(),
                map(&[
                    ("ss_dataset_dirs", "/home/user/private/dataset-a"),
                    ("ss_tag_frequency", "cat:120, dog:90"),
                    ("base_model", "/home/user/models/base"),
                ]),
            ),
            (
                "gguf-q4.gguf".to_string(),
                map(&[
                    ("quantize.imatrix.file", "/home/user/private/imatrix.txt"),
                    ("general.source.name", "/home/user/private/src"),
                    ("general.architecture", "llama"),
                ]),
            ),
            (
                "comfyui-workflow.json".to_string(),
                map(&[
                    ("prompt", "a photo of my private place"),
                    ("workflow", "load:/home/user/private/ckpt"),
                    ("steps", "20"),
                ]),
            ),
        ]
        .into_iter()
        .collect();

        let report = sanitize_corpus(&corpus);
        assert!(report.no_local_detail, "no local detail may remain");
        // The acceptance fields are all sensitive.
        let lora = sanitize_metadata(&corpus["kohya-lora.safetensors"]);
        let gguf = sanitize_metadata(&corpus["gguf-q4.gguf"]);
        let comfy = sanitize_metadata(&corpus["comfyui-workflow.json"]);
        assert!(lora.hashed.iter().any(|k| k == "ss_dataset_dirs"));
        assert!(gguf.hashed.iter().any(|k| k == "quantize.imatrix.file"));
        assert!(comfy.stripped.iter().any(|k| k == "prompt"));
        assert!(report.hashed >= 4);
        assert!(report.stripped >= 3);
        // No original local string survives anywhere.
        for (name, file) in &report.files {
            let text = format!("{name}:{}", file.values().cloned().collect::<Vec<_>>().join(","));
            assert!(!text.contains("/home/user/private"), "{name} still has local detail");
            assert!(!text.contains("my private place"), "{name} still has a prompt");
        }
    }

    #[test]
    fn the_corpus_report_counts_the_changes() {
        let corpus: BTreeMap<String, CorpusFile> = [(
            "f.gguf".to_string(),
            map(&[("quantize.imatrix.file", "/x/imatrix"), ("prompt", "hi")]),
        )]
        .into_iter()
        .collect();
        let report = sanitize_corpus(&corpus);
        assert_eq!(report.hashed, 1);
        assert_eq!(report.stripped, 1);
        assert!(report.no_local_detail);
    }

    #[test]
    fn a_non_sensitive_corpus_is_unchanged() {
        let corpus: BTreeMap<String, CorpusFile> = [(
            "f.gguf".to_string(),
            map(&[("general.architecture", "llama"), ("general.name", "m1")]),
        )]
        .into_iter()
        .collect();
        let report = sanitize_corpus(&corpus);
        assert_eq!(report.stripped, 0);
        assert_eq!(report.hashed, 0);
        assert!(report.no_local_detail);
        assert_eq!(report.files["f.gguf"]["general.architecture"], "llama");
    }

    #[test]
    fn the_field_table_covers_the_row() {
        // The row's named fields are all classified.
        for key in [
            "ss_dataset_dirs", "ss_datasets", "ss_tag_frequency",
            "ss_training_comment", "quantize.imatrix.file", "prompt",
            "workflow", "author",
        ] {
            assert!(is_sensitive_key(key), "{key} is sensitive");
        }
        // A plain field is not.
        assert!(!is_sensitive_key("general.architecture"));
    }
}
