// =============================================================================
// File: crates/nexus-detect/src/ollama_store.rs
// Purpose: Read-only Ollama local store reader (`UNX-FMT-06`, fixing
//          `UNX-GAP-08`). Scans `manifests/` and `manifests-v2/` under a
//          `ConfinedRoot`, resolves `blobs/sha256-<64hex>` without copying,
//          preserves `model`, `projector` (vision/audio encoder + projector),
//          `adapter` (LoRA), `embed`, `draft`, `license`, `params`, `template`,
//          and `system` layers, runs Stage 5 compatibility checking across
//          bound components, and emits a validated `TagRecord`.
// Inputs:  A `ConfinedRoot` pointing at an Ollama models directory (or a parent
//          folder containing `manifests/` and `blobs/`).
// Outputs: `Vec<OllamaDetectedModel>` carrying `TagRecord`, layer bindings,
//          template signals, and `DroppedTag` notes. No local absolute paths
//          enter `TagRecord`.
// Trust boundary: Manifest JSON files, blob filenames, GGUF/safetensors headers,
//                 and chat template strings are all untrusted filesystem data.
// Security controls:
//   - UNX-SR-04 / CWE-22 / CWE-59: Every manifest and blob open goes through
//     `ConfinedRoot::open_file`; digests must match `^sha256:[0-9a-f]{64}$`
//     before building `blobs/sha256-<hex>`.
//   - UNX-SR-05 / CWE-1336: `template` layers are scanned as inert UTF-8 text
//     for static markers (`<tool_call>`, `[TOOL_CALLS]`, `<think>`, FIM tokens)
//     and are NEVER evaluated or rendered as Jinja templates.
//   - UNX-SR-10 / UNX-SR-11: Display names and licence strings pass through
//     `display_safe` and `looks_local`.
//   - CWE-400: Manifest size capped at `1 MiB`; text sidecar blobs capped at
//     `64 KiB`; manifest count capped by `Limits::max_archive_entries`.
// Dependencies: `serde`, `serde_json`, `sha2`, `std`.
// =============================================================================

//! Read-only Ollama store & multimodal manifest reader (`UNX-FMT-06`).

use std::collections::BTreeMap;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::acquire::{scan_root, ApprovedRoot, Limits};
use crate::compat::{
    annotate_record, check_capabilities, summarise_by_task, CapabilityPack, Part, PropValue,
};
use crate::gguf::{read_gguf_header, read_gguf_tensors};
use crate::record::{
    build_record, facts_from_gguf, facts_from_safetensors, looks_local, DroppedTag, Evidence,
    FeatureTag, Integrity, Modality, Provenance, RecordInput, RoleTag, SubjectKind, TagRecord,
    Trust, Vocabulary,
};
use crate::registry::FormatRegistry;
use crate::safetensors::read_safetensors_header;
use crate::sniff::sniff_file;
use crate::tagger::tag;
use crate::text::display_safe;
use crate::{DetectError, Result};

/// Maximum Ollama OCI manifest JSON size (`1 MiB`, `CWE-400`).
pub const MAX_OLLAMA_MANIFEST_BYTES: u64 = 1024 * 1024;
/// Maximum text layer size read for `license` / `template` / `params` (`64 KiB`).
pub const MAX_OLLAMA_TEXT_BLOB_BYTES: u64 = 64 * 1024;

/// Layer descriptor parsed from an Ollama OCI manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OllamaLayerBinding {
    /// OCI `mediaType` (`application/vnd.ollama.image.model`, `.projector`, ...).
    pub media_type: String,
    /// Verified `sha256:<64 hex>` digest string.
    pub digest: String,
    /// Declared byte size from the manifest.
    pub declared_size: u64,
    /// Relative path inside the confined Ollama root (`blobs/sha256-<hex>`).
    pub relative_blob: PathBuf,
    /// Mapped NEXUS component roles (`["llm"]`, `["vision-encoder", "mm-projector"]`, ...).
    pub roles: Vec<String>,
}

/// Complete detection output for one Ollama tag in a local store (`UNX-FMT-06`).
#[derive(Debug, Clone, Serialize)]
pub struct OllamaDetectedModel {
    /// Model reference (`llama3.2-vision:11b`, `qwen2.5:7b`, ...).
    pub model_ref: String,
    /// Relative manifest path inside the Ollama store root.
    pub manifest_relative: PathBuf,
    /// Bound layers in manifest order (`projector` and `adapter` preserved!).
    pub layers: Vec<OllamaLayerBinding>,
    /// Combined `TagRecord` (`SubjectKind::Group` when multimodal/multi-layer, else `Component`).
    pub record: TagRecord,
    /// Any tags dropped by the vocabulary allow-list.
    pub dropped_tags: Vec<DroppedTag>,
}

#[derive(Debug, Deserialize)]
struct RawOciLayer {
    #[serde(rename = "mediaType")]
    media_type: String,
    digest: String,
    #[serde(default)]
    size: u64,
}

#[derive(Debug, Deserialize)]
struct RawOciManifest {
    #[serde(default)]
    layers: Vec<RawOciLayer>,
}

/// Validates an OCI `sha256:<64 lowercase hex>` digest (`CWE-22`).
pub fn is_valid_sha256_digest(digest: &str) -> bool {
    let Some(hex_part) = digest.strip_prefix("sha256:") else {
        return false;
    };
    hex_part.len() == 64
        && hex_part
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn blob_rel_path(digest: &str) -> Result<PathBuf> {
    if !is_valid_sha256_digest(digest) {
        return Err(DetectError::Record(
            "invalid Ollama layer digest (expected sha256:<64 lowercase hex>)".into(),
        ));
    }
    let hex_part = &digest["sha256:".len()..];
    Ok(PathBuf::from("blobs").join(format!("sha256-{hex_part}")))
}

fn roles_for_ollama_media_type(media_type: &str) -> Vec<String> {
    match media_type {
        "application/vnd.ollama.image.model" => vec!["llm".into()],
        // SECURITY & PARITY (UNX-GAP-08): Ollama bundles vision/audio encoder +
        // multimodal projector into a single `.projector` GGUF layer.
        "application/vnd.ollama.image.projector" => {
            vec!["vision-encoder".into(), "mm-projector".into()]
        }
        "application/vnd.ollama.image.adapter" => vec!["lora".into()],
        "application/vnd.ollama.image.embed" => vec!["embedder".into()],
        "application/vnd.ollama.image.draft" => vec!["draft-model".into()],
        _ => Vec::new(),
    }
}

/// Most bytes of one template the scanner looks at (`CWE-400`, `UNX-SR-03`):
/// the scan is linear over a fixed cap, so even a hostile multi-gigabyte
/// `.template` blob costs a bounded amount of work. Patterns beyond the cap
/// are not features of the record; nothing is evaluated either way
/// (`UNX-RUN-13`).
const MAX_TEMPLATE_SCAN_BYTES: usize = 1 << 20;

/// Inert static token scan over an Ollama `.template` layer (`UNX-SR-05`).
/// Never evaluates Jinja expressions: the template is treated as inert bytes,
/// the only outputs are the static feature names below, and nothing derived
/// from the template text ever reaches a record or a response. This is the
/// sandbox boundary for chat templates — NEXUS records that a template
/// exists and what static features it mentions, and never renders it
/// (`UNX-RUN-13`).
pub fn inspect_inert_chat_template(template_utf8: &str) -> Vec<&'static str> {
    let mut feats = vec!["chat"];
    let capped = &template_utf8[..template_utf8
        .char_indices()
        .map(|(i, _)| i)
        .nth(MAX_TEMPLATE_SCAN_BYTES)
        .unwrap_or(template_utf8.len())];
    let lower = capped.to_ascii_lowercase();
    if lower.contains("<tool_call>")
        || lower.contains("[tool_calls]")
        || lower.contains("<|python_tag|>")
        || lower.contains(".tools")
        || lower.contains("tool_calls")
    {
        feats.push("tools");
    }
    if lower.contains("<think>") || lower.contains("thinking") || lower.contains("<|thought|>") {
        feats.push("thinking");
    }
    if lower.contains("<|fim_prefix|>")
        || lower.contains("<fim_prefix>")
        || lower.contains(".suffix")
    {
        feats.push("insert");
    }
    feats
}

/// True when `dir` looks like the root of an Ollama model store (`blobs/` plus
/// `manifests/` or `manifests-v2/`).
pub fn is_ollama_store_root(dir: &Path) -> bool {
    dir.join("blobs").is_dir()
        && (dir.join("manifests").is_dir() || dir.join("manifests-v2").is_dir())
}

/// Scans an Ollama store through `root`, binding multimodal `projector` and
/// `adapter` layers instead of dropping them (`UNX-FMT-06`, `UNX-GAP-08`).
pub fn scan_ollama_store(root: &ApprovedRoot, limits: &Limits) -> Result<Vec<OllamaDetectedModel>> {
    let scanned = scan_root(root, limits)?;
    let mut manifest_rels: Vec<(String, PathBuf)> = Vec::new();
    for sf in scanned.files {
        let first = sf
            .relative
            .components()
            .next()
            .map(|c| c.as_os_str().to_string_lossy().into_owned())
            .unwrap_or_default();
        if first == "manifests" || first == "manifests-v2" {
            let model_ref = derive_ollama_ref_from_rel(&sf.relative, &first);
            manifest_rels.push((model_ref, sf.relative));
        }
    }
    manifest_rels.sort_by(|a, b| a.0.cmp(&b.0));

    let mut out = Vec::new();
    for (model_ref, rel_path) in manifest_rels {
        if let Ok(detected) = inspect_single_ollama_manifest(root, &model_ref, &rel_path, limits) {
            out.push(detected);
        }
    }
    Ok(out)
}

fn derive_ollama_ref_from_rel(rel: &Path, top_dir: &str) -> String {
    let comps: Vec<String> = rel
        .components()
        .map(|c| c.as_os_str().to_string_lossy().into_owned())
        .collect();
    // Standard layout: manifests/registry.ollama.ai/library/<model>/<tag>
    // or manifests/<host>/<namespace>/<model>/<tag>.
    let tail = if comps.first().map(String::as_str) == Some(top_dir) {
        &comps[1..]
    } else {
        &comps[..]
    };
    match tail {
        [_host, ns, name, tag] if ns == "library" => format!("{name}:{tag}"),
        [_host, ns, name, tag] => format!("{ns}/{name}:{tag}"),
        [name, tag] => format!("{name}:{tag}"),
        _ => tail.join("/"),
    }
}

fn read_bounded_text_blob(root: &ApprovedRoot, rel: &Path, limits: &Limits) -> Option<String> {
    let mut cf = root.open(rel, limits).ok()?;
    if cf.len > MAX_OLLAMA_TEXT_BLOB_BYTES {
        return None;
    }
    let mut buf = Vec::with_capacity(cf.len as usize);
    cf.file.read_to_end(&mut buf).ok()?;
    String::from_utf8(buf).ok()
}

fn inspect_single_ollama_manifest(
    root: &ApprovedRoot,
    model_ref: &str,
    manifest_rel: &Path,
    limits: &Limits,
) -> Result<OllamaDetectedModel> {
    let mut mf = root.open(manifest_rel, limits)?;
    if mf.len > MAX_OLLAMA_MANIFEST_BYTES {
        return Err(DetectError::Limit("Ollama manifest exceeds 1 MiB".into()));
    }
    let mut mf_bytes = Vec::with_capacity(mf.len as usize);
    mf.file.read_to_end(&mut mf_bytes)?;
    let raw: RawOciManifest = serde_json::from_slice(&mf_bytes)
        .map_err(|e| DetectError::Record(format!("invalid Ollama manifest JSON: {e}")))?;

    let manifest_sha = format!("sha256:{}", crate::record::hex(&Sha256::digest(&mf_bytes)));
    let mut bindings = Vec::new();
    let mut total_bytes = 0u64;
    let mut template_features: Vec<&'static str> = Vec::new();
    let mut declared_license: Option<String> = None;

    for l in &raw.layers {
        let rel_blob = blob_rel_path(&l.digest)?;
        let roles = roles_for_ollama_media_type(&l.media_type);
        total_bytes = total_bytes.saturating_add(l.size);
        if l.media_type == "application/vnd.ollama.image.template" {
            if let Some(txt) = read_bounded_text_blob(root, &rel_blob, limits) {
                template_features = inspect_inert_chat_template(&txt);
            }
        } else if l.media_type == "application/vnd.ollama.image.license" {
            if let Some(txt) = read_bounded_text_blob(root, &rel_blob, limits) {
                declared_license = detect_spdx_in_license_text(&txt);
            }
        }
        bindings.push(OllamaLayerBinding {
            media_type: l.media_type.clone(),
            digest: l.digest.clone(),
            declared_size: l.size,
            relative_blob: rel_blob,
            roles,
        });
    }

    let primary = bindings
        .iter()
        .find(|b| b.media_type == "application/vnd.ollama.image.model")
        .or_else(|| bindings.iter().find(|b| !b.roles.is_empty()))
        .ok_or_else(|| DetectError::Record("Ollama manifest has no weight layer".into()))?;

    let reg = FormatRegistry::builtin();
    let vocab = Vocabulary::builtin();
    let mut primary_cf = root.open(&primary.relative_blob, limits)?;
    let sniff = sniff_file(&mut primary_cf, reg, limits)?;

    let mut gguf_hdr = None;
    let mut gguf_tensors = Vec::new();
    let mut st_hdr = None;
    let mut primary_width: Option<u64> = None;

    let facts = match sniff.format.as_deref() {
        Some("gguf") => {
            let h = read_gguf_header(&mut primary_cf.file, primary_cf.len, limits)?;
            let tensors = read_gguf_tensors(&mut primary_cf.file, primary_cf.len, &h, limits)
                .unwrap_or_default();
            if let Some(arch) = &h.declared.architecture {
                let key = format!("{arch}.embedding_length");
                if let Some(crate::gguf::GgufMeta::Uint(w)) = h.metadata.get(&key) {
                    primary_width = Some(*w);
                }
            }
            let f = facts_from_gguf(&h, &tensors, Some("gguf"));
            gguf_hdr = Some(h);
            gguf_tensors = tensors;
            f
        }
        Some("safetensors") | Some("safetensors-nx") => {
            let h = read_safetensors_header(&mut primary_cf.file, primary_cf.len, limits)?;
            let f = facts_from_safetensors(&h, sniff.format.as_deref());
            st_hdr = Some(h);
            f
        }
        other => crate::rules::Facts {
            format: other.map(str::to_string),
            ..Default::default()
        },
    };

    let tagged = tag(&facts);
    let weight_layer_count = bindings.iter().filter(|b| !b.roles.is_empty()).count();
    let subject_kind = if weight_layer_count > 1 {
        SubjectKind::Group
    } else {
        SubjectKind::Component
    };
    let subject_id = if subject_kind == SubjectKind::Group {
        &manifest_sha
    } else {
        &primary.digest
    };
    let safe_name = display_safe(model_ref).0;
    let display = (!looks_local(&safe_name)).then_some(safe_name.as_str());

    let (mut record, dropped) = build_record(
        &RecordInput {
            kind: subject_kind,
            subject_id,
            display_name: display,
            sniff: &sniff,
            gguf: gguf_hdr.as_ref(),
            gguf_tensors: &gguf_tensors,
            safetensors: st_hdr.as_ref(),
            rules: Some(&tagged.outcome),
            integrity: Integrity::DigestPending,
            provenance: Provenance::HubDownload,
            total_bytes: Some(total_bytes.max(primary_cf.len)),
            location: None,
            generated_at: SystemTime::now(),
        },
        vocab,
    )?;

    // Apply inert template features at `Declared` trust (`UNX-SR-05`).
    for feat in template_features {
        if vocab.features.contains(feat) && !record.features.iter().any(|f| f.id == feat) {
            record.features.push(FeatureTag {
                id: feat.to_string(),
                trust: Trust::Declared,
                evidence: vec![Evidence {
                    rule: None,
                    key: Some("ollama.manifest.template".into()),
                    saw: format!("Ollama template layer contains static {feat} marker"),
                }],
            });
        }
    }

    // Apply licence extracted from `application/vnd.ollama.image.license` if header had none.
    if record.governance.license == "unknown" {
        if let Some(lic_key) = declared_license {
            if let Some((id, flags)) = vocab.licenses.get(&lic_key.to_ascii_lowercase()) {
                record.governance.license = id.clone();
                record.governance.license_flags = flags.clone();
                record.unknowns.retain(|u| u != "license");
            }
        }
    }

    // Build Stage 5 `Part`s for every weight layer in the Ollama manifest so
    // `model` + `projector` (e.g. LLaVA / Qwen2.5-VL /Llama-3.2-Vision) binds
    // into `image-text-to-text` + `vision`!
    let mut parts: Vec<Part> = Vec::new();
    let shared_lineage = format!("ollama-manifest:{manifest_sha}");
    for b in &bindings {
        if b.roles.is_empty() {
            continue;
        }
        for role in &b.roles {
            if vocab.roles.contains(role)
                && !record
                    .roles
                    .iter()
                    .any(|r| r.component == b.digest && &r.role == role)
            {
                record.roles.push(RoleTag {
                    component: b.digest.clone(),
                    role: role.clone(),
                    trust: Trust::Declared,
                });
            }
        }
        let mut props = BTreeMap::new();
        if b.media_type == "application/vnd.ollama.image.model" {
            if let Some(w) = primary_width.or(record.architecture.width) {
                props.insert("hidden_width".into(), PropValue::Num(w));
            }
        } else if b.media_type == "application/vnd.ollama.image.projector" {
            let proj_w = inspect_projector_projection_dim(root, &b.relative_blob, limits)
                .or(primary_width)
                .or(record.architecture.width);
            if let Some(w) = proj_w {
                props.insert("projection_dim".into(), PropValue::Num(w));
                props.insert("vision_width".into(), PropValue::Num(w));
            }
            if !record.modality.inputs.iter().any(|m| m == "image") {
                record.modality.inputs.push("image".into());
            }
        }
        parts.push(Part {
            component: b.digest.clone(),
            roles: b.roles.clone(),
            props,
            base_group: Some(record.architecture.base_group.clone()),
            languages: Vec::new(),
            lineage: vec![shared_lineage.clone()],
        });
    }

    if !parts.is_empty() {
        let cap_results = check_capabilities(&parts, CapabilityPack::builtin(), vocab)?;
        let summary = summarise_by_task(&cap_results);
        let _ = annotate_record(&mut record, &summary, vocab);
    }

    // Ensure Multimodal Modality completeness if `image-text-to-text` is present.
    if record.tasks.iter().any(|t| t.id == "image-text-to-text") {
        let Modality { inputs, outputs } = &mut record.modality;
        if !inputs.iter().any(|m| m == "image") {
            inputs.push("image".into());
        }
        if !inputs.iter().any(|m| m == "text") {
            inputs.push("text".into());
        }
        if !outputs.iter().any(|m| m == "text") {
            outputs.push("text".into());
        }
    }

    Ok(OllamaDetectedModel {
        model_ref: safe_name,
        manifest_relative: manifest_rel.to_path_buf(),
        layers: bindings,
        record,
        dropped_tags: dropped,
    })
}

fn inspect_projector_projection_dim(
    root: &ApprovedRoot,
    rel: &Path,
    limits: &Limits,
) -> Option<u64> {
    let mut cf = root.open(rel, limits).ok()?;
    let hdr = read_gguf_header(&mut cf.file, cf.len, limits).ok()?;
    for key in [
        "clip.vision.projection_dim",
        "clip.audio.projection_dim",
        "clip.projection_dim",
    ] {
        if let Some(crate::gguf::GgufMeta::Uint(w)) = hdr.metadata.get(key) {
            return Some(*w);
        }
    }
    None
}

/// Best-effort SPDX family from a licence text blob (`UNX-FMT-06`).
///
/// Matched on stable phrases only; `None` means "no known family" and the
/// caller must record `unknown-family` rather than guessing.
pub fn detect_spdx_in_license_text(text: &str) -> Option<String> {
    let lower = text.to_ascii_lowercase();
    if lower.contains("apache license") && lower.contains("version 2.0") {
        Some("apache-2.0".into())
    } else if lower.contains("llama 3.2 community license") {
        Some("llama3.2".into())
    } else if lower.contains("gemma terms of use") {
        Some("gemma".into())
    } else if lower.contains("permission is hereby granted, free of charge") {
        Some("mit".into())
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn digest_validator_rejects_traversal_and_uppercase() {
        assert!(is_valid_sha256_digest(&format!(
            "sha256:{}",
            "a".repeat(64)
        )));
        assert!(!is_valid_sha256_digest("sha256:../etc/passwd"));
        assert!(!is_valid_sha256_digest(&format!(
            "sha256:{}",
            "A".repeat(64)
        )));
    }

    #[test]
    fn inert_template_inspector_detects_tools_thinking_and_fim() {
        let feats =
            inspect_inert_chat_template("{{ messages }} <tool_call> <think> <|fim_prefix|>");
        assert!(feats.contains(&"chat"));
        assert!(feats.contains(&"tools"));
        assert!(feats.contains(&"thinking"));
        assert!(feats.contains(&"insert"));
    }

    /// The known template-injection patterns (`UNX-RUN-13`): every one is
    /// answered with static feature names only. Nothing is evaluated, nothing
    /// from the template text is echoed back, and the scan stays linear and
    /// allocation-bounded.
    #[test]
    fn known_template_injection_patterns_are_harmless() {
        const PATTERNS: &[&str] = &[
            // Jinja attribute walks toward the interpreter.
            "{{ self.__init__ }}",
            "{{ ''.__class__.__mro__[1].__subclasses__() }}",
            "{{ constructor.__globals__['os'] }}",
            "{{ request.application.__globals__.__builtins__ }}",
            // Jinja statements that would read or include files.
            "{% for x in $HOME %}{{ x }}{% endfor %}",
            "{% include '/etc/passwd' %}",
            "{% import os %}{{ os.popen('id').read() }}",
            "{% set x = config.__class__.__init__.__globals__ %}",
            // SSTI probes with observable side effects if evaluated.
            "{{ 7*7 }}",
            "{{ range(10) | map('system') }}",
            // Non-Jinja injection families.
            "${jndi:ldap://host/a}",
            "{{'a'.decode('base64')}}",
        ];
        const KNOWN: [&str; 4] = ["chat", "tools", "thinking", "insert"];
        for p in PATTERNS {
            let feats = inspect_inert_chat_template(p);
            assert!(feats.contains(&"chat"), "{p}: always a chat template");
            for f in &feats {
                assert!(KNOWN.contains(f), "{p}: unexpected feature {f}");
            }
            // The only outputs are static names — no template text, no
            // evaluated result, no path from the pattern survives.
            assert!(feats.len() <= KNOWN.len());
        }
    }

    /// The scan is bounded (`CWE-400`): a pattern beyond the cap is not a
    /// feature of the record, and a multi-megabyte template costs the same
    /// bounded scan.
    #[test]
    fn template_scan_is_bounded_and_terminates() {
        // A feature marker beyond the 1 MiB cap is not reported.
        let mut big = String::with_capacity(2 << 20);
        big.push_str("{{ messages }}");
        big.push_str(&"x".repeat(1 << 20));
        big.push_str("<tool_call>");
        let feats = inspect_inert_chat_template(&big);
        assert!(feats.contains(&"chat"));
        assert!(!feats.contains(&"tools"), "beyond the cap: not a feature");
    }
}
