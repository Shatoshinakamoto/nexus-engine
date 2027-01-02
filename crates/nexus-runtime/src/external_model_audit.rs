// =============================================================================
// File: crates/nexus-runtime/src/external_model_audit.rs
// Purpose: `NFL-3`, `NFL-7`, and `UNX-QA-12` external model discovery,
//          `CWE-22`/`CWE-59`/`CWE-918` safe root containment across `.nexus` v1,
//          `.gguf`, `.safetensors`, `.onnx`, Ollama (`manifests/` +
//          `blobs/sha256-*`), and LM Studio (`<publisher>/<model>/<file>.gguf`),
//          non-LLM asset directory exclusion, and task-level conversion-fidelity
//          gating (refuses silent commit below threshold unless explicit user
//          acceptance record is present).
// Trust Boundaries: Untrusted caller-supplied root strings, candidate paths,
//                   symlink targets, and conversion fidelity inputs.
// Security Controls:
//   - CWE-22 / CWE-73: rejects `..`, NUL bytes, control chars, percent-encoded
//     traversal (`%2e`, `%2f`, `%5c`), drive-relative (`C:foo`), root-relative
//     (`\foo`), and NTFS alternate data streams (`file.gguf:stream`).
//   - CWE-59: canonicalizes both root and candidate before containment checks so
//     symlinks/junctions escaping configured model roots are refused.
//   - CWE-918: rejects UNC (`\\server\`, `//server/`) and Windows device paths
//     (`\\?\`, `\\.\`) purely from text before touching the filesystem.
//   - CWE-400: caps roots (`MAX_MODEL_ROOTS`), path bytes (`MAX_PATH_BYTES`),
//     walk depth (`MAX_SCAN_DEPTH`), and discovered entries (`MAX_DISCOVERED_MODELS`).
//   - CWE-203: policy-only audit returns fixed refusal codes without probing
//     or leaking host filesystem existence.
// Dependencies: std, serde.
// =============================================================================

//! `NFL-3` / `NFL-7` / `UNX-QA-12` external model containment and fidelity gate.

use std::fs;
use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::direct_load::is_network_path;

/// Maximum configured model roots per audit request (`CWE-400`).
pub const MAX_MODEL_ROOTS: usize = 16;
/// Maximum byte length of any path string (`CWE-400`).
pub const MAX_PATH_BYTES: usize = 4_096;
/// Maximum recursive scan depth when discovering external models (`CWE-400`).
pub const MAX_SCAN_DEPTH: usize = 6;
/// Maximum discovered models returned by a scan (`CWE-400`).
pub const MAX_DISCOVERED_MODELS: usize = 2_000;

/// Directory names excluded as non-LLM asset directories (`NFL-7`).
const NON_LLM_DIRS: &[&str] = &[
    "images",
    "photos",
    "pictures",
    "videos",
    "video",
    "audio",
    "music",
    "textures",
    "screenshots",
    "documents",
    "downloads",
    "node_modules",
    ".git",
    "__pycache__",
    "fonts",
    "avatars",
    "backups",
];

/// Supported external and native model container/layout formats (`NFL-3`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExternalModelFormat {
    NexusV1,
    Gguf,
    Safetensors,
    Onnx,
    Ollama,
    LmStudio,
}

/// Result of auditing one external model path against containment and layout rules.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExternalModelPathAudit {
    pub accepted: bool,
    pub format: Option<ExternalModelFormat>,
    pub rejected_code: Option<String>,
    pub reason: String,
}

/// A discovered model entry relative to its configured root (no host secrets).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoveredExternalModel {
    pub root_index: usize,
    pub relative_path: String,
    pub format: ExternalModelFormat,
    pub size_bytes: u64,
}

/// Pure policy audit request for `POST /v1/nexus/external-models/audit`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExternalModelAuditRequest {
    pub roots: Vec<String>,
    pub candidate: String,
}

/// Explicit user acceptance record allowing commit of a below-threshold conversion (`UNX-QA-12`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FidelityAcceptanceRecord {
    pub accepted_by: String,
    pub reason: String,
    pub accepted_at_epoch_ms: u64,
    pub acknowledged_below_threshold: bool,
}

/// Task-level conversion-fidelity gate input (`UNX-QA-12`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ComponentFidelityInput {
    pub component_kind: String,
    pub task_metric_name: String,
    pub task_score: f64,
    pub min_threshold: f64,
    /// Diagnostic only; never used to pass or fail a conversion (`UNX-QA-12`).
    #[serde(default)]
    pub weight_cosine_diagnostic: Option<f64>,
    #[serde(default)]
    pub user_acceptance: Option<FidelityAcceptanceRecord>,
}

/// Decision of the `UNX-QA-12` conversion-fidelity gate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FidelityGateVerdict {
    CommitAllowed,
    CommitAllowedWithUserAcceptance,
    RefusedBelowThreshold,
}

/// Output report of `evaluate_conversion_fidelity`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FidelityGateReport {
    pub verdict: FidelityGateVerdict,
    pub can_commit: bool,
    pub component_kind: String,
    pub task_metric_name: String,
    pub task_score: f64,
    pub min_threshold: f64,
    pub weight_cosine_diagnostic: Option<f64>,
    pub diagnostic_note: String,
    pub reasons: Vec<String>,
}

fn reject(code: &str, reason: &str) -> ExternalModelPathAudit {
    ExternalModelPathAudit {
        accepted: false,
        format: None,
        rejected_code: Some(code.to_string()),
        reason: reason.to_string(),
    }
}

fn has_encoded_traversal(raw: &str) -> bool {
    let lower = raw.to_ascii_lowercase();
    // Reject single- and double-encoded dots/slashes used to evade lexical filters.
    lower.contains("%2e")
        || lower.contains("%2f")
        || lower.contains("%5c")
        || lower.contains("%252e")
        || lower.contains("%252f")
        || lower.contains("%255c")
        || lower.contains("%00")
}

fn has_windows_device_or_unc_prefix(raw: &str) -> bool {
    let t = raw.trim_start();
    is_network_path(t)
        || t.starts_with(r"\\?\")
        || t.starts_with(r"\\.\")
        || t.starts_with("//?/")
        || t.starts_with("//./")
}

fn has_drive_relative_or_root_slash(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    // Windows drive-relative path like `C:model.gguf` (missing slash after `:`).
    if bytes.len() >= 2
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && !matches!(bytes.get(2), Some(b'\\' | b'/'))
    {
        return true;
    }
    // Single leading backslash (`\Windows\...`) is drive-root-relative on Windows.
    if raw.starts_with('\\') && !raw.starts_with(r"\\") {
        return true;
    }
    false
}

fn has_ntfs_ads_colon(raw: &str) -> bool {
    // Allow at most one drive-letter colon at byte index 1 (e.g. `C:\models\a.gguf`).
    for (idx, ch) in raw.char_indices() {
        if ch == ':' && !(idx == 1 && raw.as_bytes()[0].is_ascii_alphabetic()) {
            return true;
        }
    }
    false
}

/// Validates raw path syntax purely from text before touching the filesystem
/// (`CWE-22`, `CWE-918`).
pub fn validate_raw_model_path(raw: &str) -> Result<(), (&'static str, &'static str)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(("empty_path", "path must not be empty"));
    }
    if trimmed.len() > MAX_PATH_BYTES {
        return Err(("path_too_long", "path exceeds 4096-byte cap"));
    }
    if trimmed.contains('\0') || trimmed.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(("invalid_char", "path contains NUL or control characters"));
    }
    if has_windows_device_or_unc_prefix(trimmed) {
        return Err((
            "unc_or_device_path",
            "UNC and Windows device paths are forbidden",
        ));
    }
    if has_encoded_traversal(trimmed) {
        return Err((
            "encoded_traversal",
            "percent-encoded traversal or separator sequences are forbidden",
        ));
    }
    if has_drive_relative_or_root_slash(trimmed) {
        return Err((
            "drive_or_root_relative",
            "drive-relative and root-relative Windows paths are forbidden",
        ));
    }
    if has_ntfs_ads_colon(trimmed) {
        return Err((
            "alternate_data_stream",
            "colon outside a Windows drive prefix is forbidden",
        ));
    }
    // Check both `/` and `\` segments so cross-platform payloads fail on every OS.
    for seg in trimmed.split(['/', '\\']) {
        if seg == ".." {
            return Err((
                "parent_traversal",
                "parent-directory traversal '..' is forbidden",
            ));
        }
    }
    Ok(())
}

fn is_non_llm_dir_name(segment: &str) -> bool {
    let lower = segment.to_ascii_lowercase();
    NON_LLM_DIRS.contains(&lower.as_str())
}

fn is_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn normalized_segments(rel: &str) -> Vec<&str> {
    rel.split(['/', '\\'])
        .filter(|s| !s.is_empty() && *s != ".")
        .collect()
}

/// Checks whether any parent directory component is a non-LLM asset folder (`NFL-7`).
pub fn contains_non_llm_dir(rel_path: &str) -> bool {
    let segs = normalized_segments(rel_path);
    if segs.len() <= 1 {
        return false;
    }
    segs[..segs.len() - 1]
        .iter()
        .any(|s| is_non_llm_dir_name(s))
}

/// Classifies a relative path into a supported external/native model layout (`NFL-3`).
/// Returns `None` for non-LLM folders (`NFL-7`) or unsupported file extensions.
pub fn classify_model_layout(rel_path: &str) -> Option<ExternalModelFormat> {
    let segs = normalized_segments(rel_path);
    if segs.is_empty() || contains_non_llm_dir(rel_path) {
        return None;
    }
    let first_lower = segs[0].to_ascii_lowercase();
    let file_name = segs[segs.len() - 1];
    let file_lower = file_name.to_ascii_lowercase();

    // Ollama layout: `manifests/<registry>/<ns>/<model>/<tag>` or `blobs/sha256-<64-hex>`.
    if first_lower == "blobs" && segs.len() == 2 {
        if let Some(hex) = file_lower.strip_prefix("sha256-") {
            if is_hex64(hex) {
                return Some(ExternalModelFormat::Ollama);
            }
        }
        return None;
    }
    if first_lower == "manifests" && segs.len() >= 4 {
        return Some(ExternalModelFormat::Ollama);
    }

    if file_lower.ends_with(".nexus") {
        return Some(ExternalModelFormat::NexusV1);
    }
    if file_lower.ends_with(".safetensors") {
        return Some(ExternalModelFormat::Safetensors);
    }
    if file_lower.ends_with(".onnx") {
        return Some(ExternalModelFormat::Onnx);
    }
    if file_lower.ends_with(".gguf") {
        // LM Studio layout: `<publisher>/<model>/<file>.gguf`.
        if segs.len() == 3 {
            return Some(ExternalModelFormat::LmStudio);
        }
        return Some(ExternalModelFormat::Gguf);
    }
    None
}

fn strip_windows_prefix_segments(path: &str) -> String {
    path.trim()
        .replace('\\', "/")
        .trim_end_matches('/')
        .to_ascii_lowercase()
}

fn is_lexical_child(root: &str, candidate: &str) -> Option<String> {
    let r = strip_windows_prefix_segments(root);
    let c = strip_windows_prefix_segments(candidate);
    if r.is_empty() || c.is_empty() {
        return None;
    }
    let prefix = format!("{r}/");
    if c.starts_with(&prefix) {
        let raw_trimmed = candidate.trim().replace('\\', "/");
        let root_len = root.trim().replace('\\', "/").trim_end_matches('/').len();
        let rel = raw_trimmed.get(root_len + 1..)?;
        if !rel.is_empty() {
            return Some(rel.to_string());
        }
    }
    None
}

fn is_absolute_text(path: &str) -> bool {
    let bytes = path.as_bytes();
    path.starts_with('/')
        || (bytes.len() >= 3
            && bytes[0].is_ascii_alphabetic()
            && bytes[1] == b':'
            && matches!(bytes[2], b'\\' | b'/'))
}

/// Pure text/policy audit of `candidate` against configured `roots` without
/// touching the host filesystem (`CWE-22`, `CWE-203`, `CWE-918`, `NFL-3`, `NFL-7`).
pub fn audit_external_model_candidate_text(
    roots: &[String],
    candidate: &str,
) -> ExternalModelPathAudit {
    if roots.is_empty() || roots.len() > MAX_MODEL_ROOTS {
        return reject(
            "invalid_roots",
            "configured model roots must contain 1..=16 entries",
        );
    }
    for root in roots {
        if let Err((code, reason)) = validate_raw_model_path(root) {
            return reject(code, reason);
        }
        if !is_absolute_text(root.trim()) {
            return reject("relative_root", "model root must be an absolute path");
        }
    }
    if let Err((code, reason)) = validate_raw_model_path(candidate) {
        return reject(code, reason);
    }

    let trimmed = candidate.trim();
    // Resolve lexical relative path against the configured roots.
    let rel_opt = if is_absolute_text(trimmed) {
        roots.iter().find_map(|r| is_lexical_child(r, trimmed))
    } else {
        let p = Path::new(trimmed);
        if p.components().all(|c| matches!(c, Component::Normal(_))) {
            Some(trimmed.replace('\\', "/"))
        } else {
            return reject(
                "invalid_relative_path",
                "relative model path must contain only normal components",
            );
        }
    };

    let Some(rel) = rel_opt else {
        return reject(
            "outside_model_roots",
            "candidate path is outside configured model roots",
        );
    };

    if contains_non_llm_dir(&rel) {
        return reject(
            "non_llm_directory",
            "candidate resides in an excluded non-LLM asset directory (NFL-7)",
        );
    }

    match classify_model_layout(&rel) {
        Some(format) => ExternalModelPathAudit {
            accepted: true,
            format: Some(format),
            rejected_code: None,
            reason: "candidate passed containment and model layout checks".to_string(),
        },
        None => reject(
            "unsupported_layout",
            "candidate does not match a supported model format or layout",
        ),
    }
}

/// Filesystem-backed containment check resolving symlinks/junctions (`CWE-59`).
pub fn audit_external_model_entry(
    roots: &[PathBuf],
    raw_candidate: &str,
) -> ExternalModelPathAudit {
    if roots.is_empty() || roots.len() > MAX_MODEL_ROOTS {
        return reject(
            "invalid_roots",
            "configured model roots must contain 1..=16 entries",
        );
    }
    if let Err((code, reason)) = validate_raw_model_path(raw_candidate) {
        return reject(code, reason);
    }

    let mut canon_roots = Vec::with_capacity(roots.len());
    for root in roots {
        let Some(root_str) = root.to_str() else {
            return reject("invalid_root", "model root is not valid UTF-8");
        };
        if has_windows_device_or_unc_prefix(root_str) {
            return reject(
                "unc_or_device_root",
                "model root cannot be UNC or device path",
            );
        }
        if let Ok(canon) = root.canonicalize() {
            if canon.is_dir() {
                canon_roots.push(canon);
            }
        }
    }
    if canon_roots.is_empty() {
        return reject(
            "missing_roots",
            "no valid local model root directory exists",
        );
    }

    let cand_path = Path::new(raw_candidate.trim());
    let resolved = if cand_path.is_absolute() {
        cand_path.canonicalize().ok()
    } else {
        if !cand_path
            .components()
            .all(|c| matches!(c, Component::Normal(_)))
        {
            return reject(
                "invalid_relative_path",
                "relative model path must contain only normal components",
            );
        }
        canon_roots
            .iter()
            .find_map(|root| root.join(cand_path).canonicalize().ok())
    };

    let Some(canon_file) = resolved else {
        return reject(
            "outside_or_missing",
            "candidate path is missing or escapes configured model roots",
        );
    };

    if !canon_file.is_file() {
        return reject("not_a_file", "candidate must resolve to a regular file");
    }

    // SECURITY: compare canonical paths on both sides so symlinks/junctions
    // pointing outside configured roots are always rejected (`CWE-59`).
    let Some(rel_path) = canon_roots
        .iter()
        .find_map(|root| canon_file.strip_prefix(root).ok())
    else {
        return reject(
            "symlink_or_root_escape",
            "canonical path escapes configured model roots (CWE-22/CWE-59)",
        );
    };

    let rel_str = rel_path.to_string_lossy().replace('\\', "/");
    if contains_non_llm_dir(&rel_str) {
        return reject(
            "non_llm_directory",
            "candidate resides in an excluded non-LLM asset directory (NFL-7)",
        );
    }

    match classify_model_layout(&rel_str) {
        Some(format) => ExternalModelPathAudit {
            accepted: true,
            format: Some(format),
            rejected_code: None,
            reason: "candidate passed canonical containment and layout checks".to_string(),
        },
        None => reject(
            "unsupported_layout",
            "candidate does not match a supported model format or layout",
        ),
    }
}

/// Safely walks configured local model roots without following escaping symlinks,
/// excluding non-LLM asset folders (`NFL-3`, `NFL-7`, `CWE-22`, `CWE-59`, `CWE-400`).
pub fn discover_external_models(roots: &[PathBuf]) -> Vec<DiscoveredExternalModel> {
    let mut found = Vec::new();
    for (root_idx, root) in roots.iter().take(MAX_MODEL_ROOTS).enumerate() {
        let Some(root_str) = root.to_str() else {
            continue;
        };
        if has_windows_device_or_unc_prefix(root_str) {
            continue;
        }
        let Ok(canon_root) = root.canonicalize() else {
            continue;
        };
        if !canon_root.is_dir() {
            continue;
        }
        let mut stack: Vec<(PathBuf, usize)> = vec![(canon_root.clone(), 0)];
        while let Some((dir, depth)) = stack.pop() {
            if depth > MAX_SCAN_DEPTH || found.len() >= MAX_DISCOVERED_MODELS {
                break;
            }
            let Ok(entries) = fs::read_dir(&dir) else {
                continue;
            };
            for entry in entries.flatten() {
                if found.len() >= MAX_DISCOVERED_MODELS {
                    break;
                }
                let path = entry.path();
                let Ok(meta) = fs::symlink_metadata(&path) else {
                    continue;
                };
                // Skip symlinks whose canonical destination escapes `canon_root`.
                if meta.file_type().is_symlink() {
                    let Ok(target) = path.canonicalize() else {
                        continue;
                    };
                    if !target.starts_with(&canon_root) {
                        continue;
                    }
                    if target.is_dir() {
                        continue;
                    }
                }
                if meta.is_dir() {
                    let name = entry.file_name().to_string_lossy().to_string();
                    if !is_non_llm_dir_name(&name) && depth < MAX_SCAN_DEPTH {
                        stack.push((path, depth + 1));
                    }
                    continue;
                }
                if !meta.is_file() {
                    continue;
                }
                let Ok(canon_file) = path.canonicalize() else {
                    continue;
                };
                let Ok(rel) = canon_file.strip_prefix(&canon_root) else {
                    continue;
                };
                let rel_str = rel.to_string_lossy().replace('\\', "/");
                if let Some(format) = classify_model_layout(&rel_str) {
                    found.push(DiscoveredExternalModel {
                        root_index: root_idx,
                        relative_path: rel_str,
                        format,
                        size_bytes: meta.len(),
                    });
                }
            }
        }
    }
    found.sort_by(|a, b| {
        a.root_index
            .cmp(&b.root_index)
            .then_with(|| a.relative_path.cmp(&b.relative_path))
    });
    found
}

/// Evaluates the `UNX-QA-12` task-level conversion-fidelity gate.
///
/// Weight cosine similarity is recorded strictly as a diagnostic and never
/// permits committing a conversion whose task-level metric is below threshold.
pub fn evaluate_conversion_fidelity(
    input: &ComponentFidelityInput,
) -> Result<FidelityGateReport, String> {
    if input.component_kind.trim().is_empty() || input.component_kind.len() > 64 {
        return Err("component_kind must be 1..=64 non-blank characters".to_string());
    }
    if input.task_metric_name.trim().is_empty() || input.task_metric_name.len() > 64 {
        return Err("task_metric_name must be 1..=64 non-blank characters".to_string());
    }
    if !input.task_score.is_finite() || input.task_score < 0.0 {
        return Err("task_score must be finite and >= 0.0".to_string());
    }
    if !input.min_threshold.is_finite() || input.min_threshold < 0.0 {
        return Err("min_threshold must be finite and >= 0.0".to_string());
    }
    if let Some(cos) = input.weight_cosine_diagnostic {
        if !cos.is_finite() {
            return Err("weight_cosine_diagnostic must be finite when provided".to_string());
        }
    }

    let diagnostic_note =
        "weight cosine is diagnostic only and never gates commit (UNX-QA-12)".to_string();
    let mut reasons = Vec::new();

    if input.task_score >= input.min_threshold {
        return Ok(FidelityGateReport {
            verdict: FidelityGateVerdict::CommitAllowed,
            can_commit: true,
            component_kind: input.component_kind.clone(),
            task_metric_name: input.task_metric_name.clone(),
            task_score: input.task_score,
            min_threshold: input.min_threshold,
            weight_cosine_diagnostic: input.weight_cosine_diagnostic,
            diagnostic_note,
            reasons,
        });
    }

    if let Some(acc) = &input.user_acceptance {
        let valid_acc = !acc.accepted_by.trim().is_empty()
            && acc.accepted_by.len() <= 128
            && !acc.reason.trim().is_empty()
            && acc.reason.len() <= 512
            && acc.accepted_at_epoch_ms > 0
            && acc.acknowledged_below_threshold;
        if valid_acc {
            reasons.push(format!(
                "task_score {} < min_threshold {}; allowed only by explicit acceptance from '{}'",
                input.task_score,
                input.min_threshold,
                acc.accepted_by.trim()
            ));
            return Ok(FidelityGateReport {
                verdict: FidelityGateVerdict::CommitAllowedWithUserAcceptance,
                can_commit: true,
                component_kind: input.component_kind.clone(),
                task_metric_name: input.task_metric_name.clone(),
                task_score: input.task_score,
                min_threshold: input.min_threshold,
                weight_cosine_diagnostic: input.weight_cosine_diagnostic,
                diagnostic_note,
                reasons,
            });
        }
        reasons.push(
            "user_acceptance record is incomplete or did not acknowledge below-threshold commit"
                .to_string(),
        );
    }

    reasons.push(format!(
        "task_score {} is below required min_threshold {} for component '{}'",
        input.task_score, input.min_threshold, input.component_kind
    ));
    Ok(FidelityGateReport {
        verdict: FidelityGateVerdict::RefusedBelowThreshold,
        can_commit: false,
        component_kind: input.component_kind.clone(),
        task_metric_name: input.task_metric_name.clone(),
        task_score: input.task_score,
        min_threshold: input.min_threshold,
        weight_cosine_diagnostic: input.weight_cosine_diagnostic,
        diagnostic_note,
        reasons,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_fixture(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "nexus_ext_model_audit_{tag}_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create fixture dir");
        dir
    }

    #[test]
    fn discovers_all_supported_layouts_and_excludes_non_llm_dirs() {
        let root = temp_fixture("layouts");
        let files = [
            "tiny.nexus",
            "llama.gguf",
            "model.safetensors",
            "embed.onnx",
            "acme/small-lm/small-lm-q4.gguf",
            "manifests/registry.ollama.ai/library/llama3/latest",
            &format!("blobs/sha256-{}", "a".repeat(64)),
            "images/photo.png",
            "audio/clip.wav",
            "documents/notes.txt",
            "node_modules/pkg/fake.gguf",
            "videos/demo.mp4",
        ];
        for rel in files {
            let full = root.join(rel);
            fs::create_dir_all(full.parent().expect("parent")).expect("mkdir");
            fs::write(&full, b"fixture").expect("write");
        }

        let found = discover_external_models(std::slice::from_ref(&root));
        let rels: Vec<(&str, ExternalModelFormat)> = found
            .iter()
            .map(|m| (m.relative_path.as_str(), m.format))
            .collect();

        assert_eq!(rels.len(), 7);
        assert!(rels.contains(&("tiny.nexus", ExternalModelFormat::NexusV1)));
        assert!(rels.contains(&("llama.gguf", ExternalModelFormat::Gguf)));
        assert!(rels.contains(&("model.safetensors", ExternalModelFormat::Safetensors)));
        assert!(rels.contains(&("embed.onnx", ExternalModelFormat::Onnx)));
        assert!(rels.contains(&(
            "acme/small-lm/small-lm-q4.gguf",
            ExternalModelFormat::LmStudio
        )));
        assert!(rels.contains(&(
            "manifests/registry.ollama.ai/library/llama3/latest",
            ExternalModelFormat::Ollama
        )));
        assert!(found
            .iter()
            .any(|m| m.relative_path.starts_with("blobs/sha256-")
                && m.format == ExternalModelFormat::Ollama));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn rejects_adversarial_traversal_unc_and_windows_escapes() {
        let roots = vec![r"A:\Models".to_string()];
        let payloads = [
            "../../../etc/passwd",
            r"..\..\Windows\System32\drivers\etc\hosts",
            "%2e%2e%2f%2e%2e%2fsecret.gguf",
            "%252e%252e%252fescape.gguf",
            r"\\server\share\model.gguf",
            r"\\?\C:\Windows\System32\cmd.exe",
            r"\\.\pipe\docker_engine",
            "model.gguf\0.txt",
            "C:evil.gguf",
            "model.gguf:hidden_stream",
            r"\Windows\System32\config\SAM",
        ];
        for bad in payloads {
            let res = audit_external_model_candidate_text(&roots, bad);
            assert!(!res.accepted, "expected rejection for {bad:?}");
            assert!(res.rejected_code.is_some());
        }
    }

    #[test]
    fn canonical_containment_rejects_escape_outside_root() {
        let base = temp_fixture("escape");
        let root = base.join("models");
        let outside = base.join("outside.gguf");
        fs::create_dir_all(&root).expect("mkdir root");
        fs::write(root.join("ok.gguf"), b"ok").expect("write inside");
        fs::write(&outside, b"secret").expect("write outside");

        let ok = audit_external_model_entry(std::slice::from_ref(&root), "ok.gguf");
        assert!(ok.accepted);
        assert_eq!(ok.format, Some(ExternalModelFormat::Gguf));

        let escaped =
            audit_external_model_entry(std::slice::from_ref(&root), outside.to_str().unwrap());
        assert!(!escaped.accepted);
        assert_eq!(
            escaped.rejected_code.as_deref(),
            Some("symlink_or_root_escape")
        );

        #[cfg(unix)]
        {
            let link = root.join("link.gguf");
            std::os::unix::fs::symlink(&outside, &link).expect("symlink");
            let sym = audit_external_model_entry(std::slice::from_ref(&root), "link.gguf");
            assert!(!sym.accepted);
        }

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn fidelity_gate_refuses_silent_commit_even_with_high_cosine() {
        let refused = evaluate_conversion_fidelity(&ComponentFidelityInput {
            component_kind: "lm_head".to_string(),
            task_metric_name: "exact_match".to_string(),
            task_score: 0.72,
            min_threshold: 0.85,
            weight_cosine_diagnostic: Some(0.9999),
            user_acceptance: None,
        })
        .expect("valid input");
        assert!(!refused.can_commit);
        assert_eq!(refused.verdict, FidelityGateVerdict::RefusedBelowThreshold);

        let accepted = evaluate_conversion_fidelity(&ComponentFidelityInput {
            component_kind: "lm_head".to_string(),
            task_metric_name: "exact_match".to_string(),
            task_score: 0.72,
            min_threshold: 0.85,
            weight_cosine_diagnostic: Some(0.9999),
            user_acceptance: Some(FidelityAcceptanceRecord {
                accepted_by: "owner".to_string(),
                reason: "experimental draft test".to_string(),
                accepted_at_epoch_ms: 1_767_267_200_000,
                acknowledged_below_threshold: true,
            }),
        })
        .expect("valid input");
        assert!(accepted.can_commit);
        assert_eq!(
            accepted.verdict,
            FidelityGateVerdict::CommitAllowedWithUserAcceptance
        );

        let passed = evaluate_conversion_fidelity(&ComponentFidelityInput {
            component_kind: "router".to_string(),
            task_metric_name: "pass_rate".to_string(),
            task_score: 0.91,
            min_threshold: 0.85,
            weight_cosine_diagnostic: None,
            user_acceptance: None,
        })
        .expect("valid input");
        assert!(passed.can_commit);
        assert_eq!(passed.verdict, FidelityGateVerdict::CommitAllowed);
    }
}
