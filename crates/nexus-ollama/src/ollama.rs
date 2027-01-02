// =============================================================================
// File: crates/nexus-ollama/src/ollama.rs
// Purpose: Local Ollama model store discovery (`OLLAMA_MODELS`, `~/.ollama/models`),
//          OCI manifest JSON parsing (`manifests/<reg>/<ns>/<model>/<tag>`),
//          strict SHA-256 digest allow-list blob path resolution, and optional
//          streaming SHA-256 digest verification.
// Inputs/Outputs: Reads Ollama OCI manifests and resolves GGUF model blobs,
//                 chat templates, system prompts, parameters, and projectors.
// Trust Boundaries: Untrusted OCI manifest JSON, model references, and digests
//                   used to construct filesystem paths.
// Security Controls:
//   - NIST SP 800-53 SI-10 (Information Input Validation) & SC-13 (FIPS 180-4).
//   - OWASP ASVS L2 V5.1 / V12.3 (Path Traversal prevention).
//   - CWE-22 (Path Traversal): Strict `^sha256:[0-9a-f]{64}$` allow-list on
//     blob digests and strict segment validation on model refs (rejects `..`,
//     slashes, null bytes, and path escapes).
//   - CWE-400 (Resource Exhaustion): Bounded manifest and text-blob reads (<= 4 MiB).
// Dependencies: `serde`, `serde_json`, `sha2`, `hex`, `crate::error`.
// =============================================================================

use crate::error::{fmt_err, Error, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};

/// Maximum size for OCI manifest JSON and small metadata blobs (template/system/params) (`CWE-400`).
const MAX_SMALL_BLOB_BYTES: u64 = 4 * 1024 * 1024;

/// Ollama OCI media types.
pub const MEDIA_TYPE_MODEL: &str = "application/vnd.ollama.image.model";
pub const MEDIA_TYPE_TEMPLATE: &str = "application/vnd.ollama.image.template";
pub const MEDIA_TYPE_SYSTEM: &str = "application/vnd.ollama.image.system";
pub const MEDIA_TYPE_PARAMS: &str = "application/vnd.ollama.image.params";
pub const MEDIA_TYPE_PROJECTOR: &str = "application/vnd.ollama.image.projector";
pub const MEDIA_TYPE_LICENSE: &str = "application/vnd.ollama.image.license";

/// OCI image manifest layer entry as written by Ollama.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OciLayer {
    /// Layer media type (e.g., `application/vnd.ollama.image.model`).
    #[serde(rename = "mediaType")]
    pub media_type: String,
    /// Content digest (`sha256:<64 lowercase hex chars>`).
    pub digest: String,
    /// Blob byte size.
    #[serde(default)]
    pub size: u64,
}

/// Ollama OCI manifest JSON schema.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OciManifest {
    /// OCI schema version (typically `2`).
    #[serde(rename = "schemaVersion", default)]
    pub schema_version: u32,
    /// Media type of the manifest.
    #[serde(rename = "mediaType", default)]
    pub media_type: String,
    /// Optional config descriptor.
    #[serde(default)]
    pub config: Option<OciLayer>,
    /// Ordered layer descriptors (model GGUF, template, system, params, projector, license). Some cloud manifests
    /// write `"layers": null`; that reads as no layers.
    #[serde(default, deserialize_with = "null_as_empty")]
    pub layers: Vec<OciLayer>,
}

/// Reads a JSON `null` as an empty list (Ollama cloud manifests write `"layers": null`).
fn null_as_empty<'de, D>(d: D) -> std::result::Result<Vec<OciLayer>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Ok(<Option<Vec<OciLayer>> as serde::Deserialize>::deserialize(d)?.unwrap_or_default())
}

/// Resolved local Ollama model entry with verified safe blob paths and extracted metadata.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OllamaModelEntry {
    /// Model name (e.g., `llama3` or `library/llama3`).
    pub name: String,
    /// Model tag (e.g., `latest`, `8b-q4_K_M`).
    pub tag: String,
    /// Full display reference (`name:tag`).
    pub full_ref: String,
    /// Path to the OCI manifest JSON file.
    pub manifest_path: PathBuf,
    /// Safe resolved path to the GGUF model blob (`blobs/sha256-<hex>`).
    pub model_blob_path: PathBuf,
    /// Validated `sha256:<64-hex>` digest of the GGUF model blob.
    pub model_digest: String,
    /// Declared size of the model blob in bytes.
    pub model_size_bytes: u64,
    /// Supported chat renderer explicitly declared by the OCI config, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chat_renderer: Option<String>,
    /// Optional chat template extracted from `image.template` blob.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chat_template: Option<String>,
    /// Optional system prompt extracted from `image.system` blob.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub system_prompt: Option<String>,
    /// Optional generation parameters extracted from `image.params` blob.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parameters: Option<serde_json::Value>,
    /// Optional multimodal projector blob path (`image.projector`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub projector_blob_path: Option<PathBuf>,
    /// Optional license text snippet.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub license: Option<String>,
}

/// Discovers the local Ollama models directory in precedence order:
/// 1. Explicit `override_dir` (if provided)
/// 2. `OLLAMA_MODELS` environment variable
/// 3. `~/.ollama/models` (`HOME` or `USERPROFILE`)
/// 4. `/usr/share/ollama/.ollama/models`
pub fn discover_models_dir(override_dir: Option<&Path>) -> Option<PathBuf> {
    if let Some(dir) = override_dir {
        if dir.is_dir() {
            return Some(dir.to_path_buf());
        }
    }
    if let Ok(env_dir) = std::env::var("OLLAMA_MODELS") {
        let p = PathBuf::from(env_dir);
        if p.is_dir() {
            return Some(p);
        }
    }
    if let Ok(home) = std::env::var("HOME").or_else(|_| std::env::var("USERPROFILE")) {
        let p = PathBuf::from(home).join(".ollama").join("models");
        if p.is_dir() {
            return Some(p);
        }
    }
    let system_p = PathBuf::from("/usr/share/ollama/.ollama/models");
    if system_p.is_dir() {
        return Some(system_p);
    }
    None
}

/// Strictly validates a content digest against the allow-list `^sha256:[0-9a-f]{64}$`
/// (or raw 64 lowercase hex digits if `allow_bare` is not needed — here `sha256:` prefix is required).
///
/// Returns the 64-character lowercase hex digest without the `"sha256:"` prefix.
///
/// # Security
/// Prevents path traversal (`CWE-22`) when mapping OCI digests into `blobs/sha256-<hex>` paths.
pub fn validate_sha256_digest(digest: &str) -> Result<String> {
    // SECURITY: Strict allow-list validation preventing path traversal (CWE-22, NIST SI-10).
    let hex_part = digest.strip_prefix("sha256:").ok_or_else(|| {
        Error::Security(format!(
            "invalid digest format (expected 'sha256:<64 lowercase hex>'): '{digest}'"
        ))
    })?;
    if hex_part.len() != 64
        || !hex_part
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(Error::Security(format!(
            "invalid SHA-256 hex digest (CWE-22 allow-list failed): '{digest}'"
        )));
    }
    Ok(hex_part.to_string())
}

/// Safely resolves an OCI `sha256:<64-hex>` digest to `<models_dir>/blobs/sha256-<64-hex>`.
///
/// # Security
/// Enforces strict 64-lowercase-hex allow-list (`CWE-22`) so malicious manifests with
/// `sha256:../../etc/passwd` can never escape `<models_dir>/blobs/`.
pub fn resolve_blob_path(models_dir: &Path, digest: &str) -> Result<PathBuf> {
    let hex = validate_sha256_digest(digest)?;
    Ok(models_dir.join("blobs").join(format!("sha256-{hex}")))
}

/// Verifies a file's SHA-256 digest (`FIPS 180-4`) via streaming 64 KiB buffered reads.
///
/// `expected_digest` may be either `"sha256:<64-hex>"` or `"<64-hex>"`.
pub fn verify_file_sha256(path: &Path, expected_digest: &str) -> Result<()> {
    let expected_hex = if expected_digest.starts_with("sha256:") {
        validate_sha256_digest(expected_digest)?
    } else {
        validate_sha256_digest(&format!("sha256:{expected_digest}"))?
    };

    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let actual_hex = hex::encode(hasher.finalize());
    if actual_hex != expected_hex {
        return Err(Error::Digest {
            what: path.display().to_string(),
            expected: expected_hex,
            actual: actual_hex,
        });
    }
    Ok(())
}

/// Validates a single manifest path segment (`registry`, `namespace`, `model`, `tag`) against `CWE-22`.
fn validate_ref_segment(seg: &str) -> Result<()> {
    if seg.is_empty()
        || seg == "."
        || seg == ".."
        || seg.contains('/')
        || seg.contains('\\')
        || seg.contains('\0')
        || seg.contains("..")
    {
        return Err(Error::Security(format!(
            "unsafe Ollama model reference segment rejected (CWE-22): '{seg}'"
        )));
    }
    Ok(())
}

fn read_small_text_blob(path: &Path) -> Result<Option<String>> {
    if !path.is_file() {
        return Ok(None);
    }
    let len = fs::metadata(path)?.len();
    // SECURITY: Cap text blob read size (CWE-400).
    if len > MAX_SMALL_BLOB_BYTES {
        return fmt_err(format!(
            "metadata blob '{}' exceeds safety limit ({len} bytes)",
            path.display()
        ));
    }
    let bytes = fs::read(path)?;
    Ok(Some(String::from_utf8_lossy(&bytes).into_owned()))
}

/// Parses a single Ollama OCI manifest file and resolves all referenced blobs safely.
pub fn parse_ollama_manifest(
    models_dir: &Path,
    manifest_path: &Path,
    name: &str,
    tag: &str,
) -> Result<OllamaModelEntry> {
    let meta = fs::metadata(manifest_path)?;
    // SECURITY: Cap manifest file size (CWE-400).
    if meta.len() > MAX_SMALL_BLOB_BYTES {
        return fmt_err(format!(
            "Ollama manifest '{}' exceeds safety limit",
            manifest_path.display()
        ));
    }
    let raw = fs::read_to_string(manifest_path)?;
    let manifest: OciManifest = serde_json::from_str(&raw)?;

    // Ollama may select a built-in renderer from its config rather than the
    // template layer. Enable only the renderer we explicitly implement; do not
    // infer chat format from a model name or generic GPT-2 vocabulary.
    let config_json = match &manifest.config {
        Some(config) => {
            let path = resolve_blob_path(models_dir, &config.digest)?;
            read_small_text_blob(&path)?
                .and_then(|text| serde_json::from_str::<serde_json::Value>(&text).ok())
        }
        None => None,
    };
    let chat_renderer = config_json
        .as_ref()
        .and_then(|value| {
            value
                .get("renderer")
                .and_then(|v| v.as_str())
                .map(str::to_owned)
        })
        .filter(|name| name == "qwen3-coder");
    // Ollama cloud models (`gpt-oss:120b-cloud`, `qwen3-coder:480b-cloud`, ...) are manifests whose config names a
    // remote host and that carry no weights: the model runs on Ollama's service (MA-26).
    // A cloud manifest can also lack a readable config; Ollama names every cloud tag `cloud` or `*-cloud`, so a
    // manifest with no model layer and such a tag is a cloud model too.
    let cloud_tag = tag == "cloud" || tag.ends_with("-cloud");
    let is_cloud = cloud_tag
        || config_json.as_ref().is_some_and(|v| {
            v.get("remote_host")
                .and_then(|h| h.as_str())
                .is_some_and(|h| !h.is_empty())
                || v.get("remote_model")
                    .and_then(|h| h.as_str())
                    .is_some_and(|h| !h.is_empty())
        });

    let mut model_blob_path: Option<PathBuf> = None;
    let mut model_digest: Option<String> = None;
    let mut model_size_bytes: u64 = 0;
    let mut chat_template: Option<String> = None;
    let mut system_prompt: Option<String> = None;
    let mut parameters: Option<serde_json::Value> = None;
    let mut projector_blob_path: Option<PathBuf> = None;
    let mut license: Option<String> = None;

    for layer in &manifest.layers {
        // SECURITY: Validate every layer digest before touching filesystem (CWE-22).
        let blob_path = resolve_blob_path(models_dir, &layer.digest)?;
        match layer.media_type.as_str() {
            MEDIA_TYPE_MODEL => {
                model_blob_path = Some(blob_path);
                model_digest = Some(layer.digest.clone());
                model_size_bytes = layer.size;
            }
            MEDIA_TYPE_TEMPLATE => {
                chat_template = read_small_text_blob(&blob_path)?;
            }
            MEDIA_TYPE_SYSTEM => {
                system_prompt = read_small_text_blob(&blob_path)?;
            }
            MEDIA_TYPE_PARAMS => {
                if let Some(txt) = read_small_text_blob(&blob_path)? {
                    if let Ok(v) = serde_json::from_str::<serde_json::Value>(&txt) {
                        parameters = Some(v);
                    }
                }
            }
            MEDIA_TYPE_PROJECTOR => {
                if blob_path.is_file() {
                    projector_blob_path = Some(blob_path);
                }
            }
            MEDIA_TYPE_LICENSE => {
                license = read_small_text_blob(&blob_path)?;
            }
            _ => {}
        }
    }

    if is_cloud && model_blob_path.is_none() {
        // SECURITY: the remote host is not echoed (CWE-200); the reference alone tells the user which model it is.
        return Err(Error::Unsupported(format!(
            "'{name}:{tag}' is an Ollama cloud model: it runs on a remote service and has no weights on this computer, so there is nothing to convert or fuse"
        )));
    }
    let model_blob_path = model_blob_path.ok_or_else(|| {
        Error::Format(format!(
            "Ollama manifest '{}' contains no '{}' layer",
            manifest_path.display(),
            MEDIA_TYPE_MODEL
        ))
    })?;
    let model_digest = model_digest.unwrap_or_default();
    if model_size_bytes == 0 && model_blob_path.is_file() {
        model_size_bytes = fs::metadata(&model_blob_path).map(|m| m.len()).unwrap_or(0);
    }

    Ok(OllamaModelEntry {
        name: name.to_string(),
        tag: tag.to_string(),
        full_ref: format!("{name}:{tag}"),
        manifest_path: manifest_path.to_path_buf(),
        model_blob_path,
        model_digest,
        model_size_bytes,
        chat_renderer,
        chat_template,
        system_prompt,
        parameters,
        projector_blob_path,
        license,
    })
}

/// Why an installed Ollama model can not be used locally (MA-26).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UnavailableKind {
    /// A cloud model: the manifest names a remote host and there are no local weights.
    Cloud,
    /// The manifest points at a weights blob that is not on disk (an interrupted or removed download).
    MissingWeights,
    /// The manifest could not be read or has no model layer.
    Unreadable,
}

/// An installed Ollama model reference that [`list_ollama_models`] leaves out, with the reason.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnavailableOllamaModel {
    pub full_ref: String,
    pub kind: UnavailableKind,
    /// Plain-language reason with no file paths (CWE-200).
    pub reason: String,
}

/// Lists the installed Ollama references that can not be converted or fused here, so a caller can say why a model
/// the user sees in `ollama list` is missing instead of dropping it silently (MA-26).
pub fn list_unavailable_ollama_models(models_dir: &Path) -> Result<Vec<UnavailableOllamaModel>> {
    let available: std::collections::BTreeSet<String> = list_ollama_models(models_dir)?
        .into_iter()
        .map(|e| e.full_ref)
        .collect();
    let mut seen_unavail = std::collections::BTreeSet::new();
    let mut out = Vec::new();
    for (path, display, tag) in ollama_manifest_paths(models_dir)? {
        let full_ref = format!("{display}:{tag}");
        if available.contains(&full_ref) || !seen_unavail.insert(full_ref.clone()) {
            continue;
        }
        match parse_ollama_manifest(models_dir, &path, &display, &tag) {
            Ok(entry) if entry.model_blob_path.is_file() => {}
            Ok(_) => out.push(UnavailableOllamaModel {
                full_ref,
                kind: UnavailableKind::MissingWeights,
                reason:
                    "the weights file this manifest names is not on disk (re-run `ollama pull`)"
                        .into(),
            }),
            Err(Error::Unsupported(_)) => out.push(UnavailableOllamaModel {
                full_ref,
                kind: UnavailableKind::Cloud,
                reason: "Ollama cloud model: runs on a remote service, no local weights".into(),
            }),
            Err(_) => out.push(UnavailableOllamaModel {
                full_ref,
                kind: UnavailableKind::Unreadable,
                reason: "the manifest could not be read or has no model layer".into(),
            }),
        }
    }
    Ok(out)
}

/// Lists all valid Ollama models found under `<models_dir>/manifests` and `<models_dir>/manifests-v2`.
/// When a `manifests/` entry is missing or corrupted (for example zero-filled after a crash),
/// a valid matching entry under `manifests-v2/` is used instead. Entries are deduplicated by `(name, tag)`.
/// Cloud models and manifests whose weights are missing are left out; [`list_unavailable_ollama_models`] names them.
pub fn list_ollama_models(models_dir: &Path) -> Result<Vec<OllamaModelEntry>> {
    let mut entries = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    for (path, display, tag) in ollama_manifest_paths(models_dir)? {
        let key = (display.clone(), tag.clone());
        if seen.contains(&key) {
            continue;
        }
        if let Ok(entry) = parse_ollama_manifest(models_dir, &path, &display, &tag) {
            if entry.model_blob_path.is_file() {
                seen.insert(key);
                entries.push(entry);
            }
        }
    }
    Ok(entries)
}

/// Every `(manifest path, display name, tag)` under `<models_dir>/manifests` followed by `<models_dir>/manifests-v2`.
fn ollama_manifest_paths(models_dir: &Path) -> Result<Vec<(PathBuf, String, String)>> {
    let mut entries = Vec::new();
    for root_name in ["manifests", "manifests-v2"] {
        let manifests_root = models_dir.join(root_name);
        if !manifests_root.is_dir() {
            continue;
        }
        for reg_entry in sorted_dir_entries(&manifests_root)? {
            if !reg_entry.is_dir() {
                continue;
            }
            let reg_name = file_name_str(&reg_entry)?;
            for ns_entry in sorted_dir_entries(&reg_entry)? {
                if !ns_entry.is_dir() {
                    continue;
                }
                let ns_name = file_name_str(&ns_entry)?;
                for model_entry in sorted_dir_entries(&ns_entry)? {
                    if !model_entry.is_dir() {
                        continue;
                    }
                    let model_name = file_name_str(&model_entry)?;
                    for tag_entry in sorted_dir_entries(&model_entry)? {
                        if !tag_entry.is_file() {
                            continue;
                        }
                        let tag_name = file_name_str(&tag_entry)?;
                        let is_default_reg =
                            reg_name == "registry.ollama.ai" || reg_name == "ollama.com";
                        let display_name = if is_default_reg && ns_name == "library" {
                            model_name.clone()
                        } else if is_default_reg {
                            format!("{ns_name}/{model_name}")
                        } else {
                            format!("{reg_name}/{ns_name}/{model_name}")
                        };
                        entries.push((tag_entry.clone(), display_name, tag_name));
                    }
                }
            }
        }
    }

    Ok(entries)
}

/// Resolves an Ollama model reference (e.g., `"llama3:8b"`, `"llama3"`, `"library/llama3:latest"`,
/// `"registry.ollama.ai/library/llama3:latest"`) within `models_dir`.
///
/// # Security
/// Rejects path traversal segments (`..`, `/`, `\`, null bytes) (`CWE-22`).
pub fn resolve_ollama_model(models_dir: &Path, model_ref: &str) -> Result<OllamaModelEntry> {
    let trimmed = model_ref.trim();
    if trimmed.is_empty() {
        return fmt_err("empty Ollama model reference");
    }

    let (name_part, tag) = match trimmed.rsplit_once(':') {
        Some((n, t)) if !t.contains('/') => (n, t),
        _ => (trimmed, "latest"),
    };
    validate_ref_segment(tag)?;

    let parts: Vec<&str> = name_part.split('/').collect();
    let (registry, namespace, model) = match parts.as_slice() {
        [m] => ("registry.ollama.ai", "library", *m),
        [ns, m] => ("registry.ollama.ai", *ns, *m),
        [reg, ns, m] => (*reg, *ns, *m),
        _ => {
            return Err(Error::Security(format!(
                "invalid Ollama model reference format: '{model_ref}'"
            )));
        }
    };
    validate_ref_segment(registry)?;
    validate_ref_segment(namespace)?;
    validate_ref_segment(model)?;

    let display_name = if registry == "registry.ollama.ai" && namespace == "library" {
        model.to_string()
    } else if registry == "registry.ollama.ai" {
        format!("{namespace}/{model}")
    } else {
        format!("{registry}/{namespace}/{model}")
    };

    let manifest_path = models_dir
        .join("manifests")
        .join(registry)
        .join(namespace)
        .join(model)
        .join(tag);

    let first_err = if manifest_path.is_file() {
        match parse_ollama_manifest(models_dir, &manifest_path, &display_name, tag) {
            Ok(entry) => return Ok(entry),
            Err(err) => Some(err),
        }
    } else {
        None
    };

    // Fall back to Ollama's `manifests-v2` tree (maps `registry.ollama.ai` -> `ollama.com`),
    // rescuing models whose legacy `manifests/` entry is absent or zeroed/corrupted.
    let v2_reg = if registry == "registry.ollama.ai" {
        "ollama.com"
    } else {
        registry
    };
    let v2_path = models_dir
        .join("manifests-v2")
        .join(v2_reg)
        .join(namespace)
        .join(model)
        .join(tag);
    if v2_path.is_file() {
        if let Ok(entry) = parse_ollama_manifest(models_dir, &v2_path, &display_name, tag) {
            return Ok(entry);
        }
    }

    Err(first_err.unwrap_or_else(|| {
        Error::NotFound(format!(
            "Ollama model '{model_ref}' not found at '{}'",
            manifest_path.display()
        ))
    }))
}

fn sorted_dir_entries(dir: &Path) -> Result<Vec<PathBuf>> {
    let mut out = Vec::new();
    for e in fs::read_dir(dir)? {
        let e = e?;
        let name = e.file_name();
        if let Some(s) = name.to_str() {
            if s.starts_with('.') {
                continue;
            }
        }
        out.push(e.path());
    }
    out.sort();
    Ok(out)
}

fn file_name_str(path: &Path) -> Result<String> {
    path.file_name()
        .and_then(|n| n.to_str())
        .map(|s| s.to_string())
        .ok_or_else(|| Error::Format(format!("non-UTF-8 path segment '{}'", path.display())))
}

#[cfg(test)]
mod cloud_tests {
    use super::*;
    use sha2::{Digest, Sha256};

    /// Writes `bytes` as a content-addressed blob and returns its `sha256:<hex>` digest.
    fn blob(dir: &Path, bytes: &[u8]) -> String {
        let hex = hex::encode(Sha256::digest(bytes));
        fs::write(dir.join("blobs").join(format!("sha256-{hex}")), bytes).unwrap();
        format!("sha256:{hex}")
    }

    fn manifest(dir: &Path, model: &str, tag: &str, config: &str, layers: &[(&str, String)]) {
        let config = blob(dir, config.as_bytes());
        let layers: Vec<_> = layers
            .iter()
            .map(|(m, d)| serde_json::json!({"mediaType": m, "digest": d, "size": 1}))
            .collect();
        let m = serde_json::json!({"schemaVersion": 2, "config": {"mediaType": "x", "digest": config, "size": 1}, "layers": layers});
        let p = dir.join("manifests/registry.ollama.ai/library").join(model);
        fs::create_dir_all(&p).unwrap();
        fs::write(p.join(tag), m.to_string()).unwrap();
    }

    /// MA-26: a cloud model and a manifest with missing weights are named with a reason, not dropped silently, and
    /// the cloud reason never echoes the remote host (CWE-200).
    #[test]
    fn cloud_and_missing_weight_models_are_reported_not_listed() {
        let dir = std::env::temp_dir().join(format!("nexus-cloud-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("blobs")).unwrap();
        let weights = blob(&dir, b"GGUF-not-really");
        manifest(
            &dir,
            "local",
            "latest",
            "{}",
            &[(MEDIA_TYPE_MODEL, weights)],
        );
        manifest(
            &dir,
            "gpt-oss",
            "120b-cloud",
            r#"{"remote_host":"https://remote.example:443","remote_model":"gpt-oss:120b"}"#,
            &[],
        );
        // A cloud manifest with `"layers": null` and no remote fields in its config (seen on a real install).
        let p = dir.join("manifests/registry.ollama.ai/library/qwen3-coder");
        fs::create_dir_all(&p).unwrap();
        fs::write(p.join("480b-cloud"), r#"{"schemaVersion":2,"layers":null}"#).unwrap();
        let gone = format!("sha256:{}", "ab".repeat(32));
        manifest(&dir, "partial", "latest", "{}", &[(MEDIA_TYPE_MODEL, gone)]);

        let listed: Vec<_> = list_ollama_models(&dir)
            .unwrap()
            .into_iter()
            .map(|e| e.full_ref)
            .collect();
        assert_eq!(listed, ["local:latest"]);
        let missing = list_unavailable_ollama_models(&dir).unwrap();
        let kinds: Vec<_> = missing
            .iter()
            .map(|m| (m.full_ref.as_str(), m.kind.clone()))
            .collect();
        assert_eq!(
            kinds,
            [
                ("gpt-oss:120b-cloud", UnavailableKind::Cloud),
                ("partial:latest", UnavailableKind::MissingWeights),
                ("qwen3-coder:480b-cloud", UnavailableKind::Cloud)
            ]
        );
        let err = resolve_ollama_model(&dir, "gpt-oss:120b-cloud")
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("cloud model") && !err.contains("remote.example"),
            "{err}"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn manifests_v2_rescues_zeroed_legacy_manifest() {
        let dir = std::env::temp_dir().join(format!("nexus-v2-rescue-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("blobs")).unwrap();
        let weights = blob(&dir, b"GGUF-v2");
        let cfg = blob(&dir, b"{}");
        // Legacy manifests/ entry is zero-filled (matching real A:\OllamaModels crash stubs).
        let legacy_dir = dir.join("manifests/registry.ollama.ai/library/llama3.2");
        fs::create_dir_all(&legacy_dir).unwrap();
        fs::write(legacy_dir.join("1b"), vec![0u8; 64]).unwrap();
        // Valid matching manifest sits in manifests-v2/ollama.com/library/llama3.2/1b.
        let v2_dir = dir.join("manifests-v2/ollama.com/library/llama3.2");
        fs::create_dir_all(&v2_dir).unwrap();
        let m = serde_json::json!({
            "schemaVersion": 2,
            "config": {"mediaType": "x", "digest": cfg, "size": 2},
            "layers": [{"mediaType": MEDIA_TYPE_MODEL, "digest": weights, "size": 7}]
        });
        fs::write(v2_dir.join("1b"), m.to_string()).unwrap();

        let listed = list_ollama_models(&dir).unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].full_ref, "llama3.2:1b");
        let resolved = resolve_ollama_model(&dir, "llama3.2:1b").unwrap();
        assert_eq!(resolved.full_ref, "llama3.2:1b");
        let unavail = list_unavailable_ollama_models(&dir).unwrap();
        assert!(unavail.is_empty());
        let _ = fs::remove_dir_all(&dir);
    }
}
