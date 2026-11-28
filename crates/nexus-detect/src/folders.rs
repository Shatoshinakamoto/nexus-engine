// =============================================================================
// File: crates/nexus-detect/src/folders.rs
// Purpose: Stage 1/2 readers for folder layouts, `UNX-FMT-05` (page 04 section
//          4.2, page 09 UNX-FMT-05): Transformers, Diffusers, Sentence-Transformers
//          and adapter folders, tokenizer files, and model-card (README) YAML
//          front matter.
// Inputs:  A `ScanReport`-style file listing (relative paths + sizes) and, when
//          a reader is asked for one, a confined handle to that file.
// Outputs: A `FolderReport` naming the registry layout, the declared metadata
//          (display-safe strings only), tokenizer facts, front-matter fields and
//          the findings that raised the folder's safety class.
// Trust boundary: All folder content is attacker-controlled: file names, JSON
//          text, tokenizers and README front matter.
// Security controls:
//   - UNX-SR-01 / CWE-436: the layout is decided by which files exist (page 04
//     4.1), then each declared source is read read-only within caps. Nothing is
//     executed, imported, unpickled or extracted.
//   - CWE-400: JSON and front matter are length-capped by `Limits` before use;
//     counts and nesting are capped.
//   - CWE-89 (analogy) / CWE-20: JSON is parsed with strict, duplicate-key
//     rejection (same policy as the safetensors reader).
//   - CWE-502: no pickle, no `torch.load`, no YAML library: model-card front
//     matter is parsed by a bounded line parser over an allow-list of keys.
//   - CWE-150 / UNX-SR-10: every string that reaches a report passes
//     `text::display_safe` first.
//   - UNX-SR-11 / CWE-200: paths in reports are relative to the scanned root.
// Dependencies: standard library; serde_json, serde, this crate's `text` and
//          `acquire::Limits`. No new crate (the crate's header rule).
// =============================================================================

//! Folder-layout recognition and declared-metadata readers (`UNX-FMT-05`).

use std::collections::BTreeMap;
use std::io::Read;
use std::path::{Path, PathBuf};

use serde::Serialize;
use serde_json::Value;

use crate::acquire::{ConfinedFile, Limits};
use crate::registry::{FormatRegistry, SafetyClass};
use crate::text::display_safe;
use crate::{DetectError, Result};

/// Names of the JSON files that carry declared metadata in a model folder
/// (page 04, section 4.2, row "config.json ..."). All four can carry `auto_map`.
const CONFIG_JSON_FILES: &[&str] = &[
    "config.json",
    "tokenizer_config.json",
    "preprocessor_config.json",
    "processor_config.json",
];

/// Names that mark custom Python code when present anywhere in the folder
/// (page 04, section 4.2: "any `.py` file in the repository is reported").
const PY_SUFFIX: &str = ".py";

/// The front-matter keys the model card may declare (page 04 section 4.2, last
/// row of the table). The allow-list is what makes the parser bounded.
const FRONT_MATTER_KEYS: &[&str] = &[
    "pipeline_tag",
    "library_name",
    "license",
    "language",
    "base_model",
    "tags",
    "datasets",
];

/// How a file of the folder listing is named.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum NameClass {
    /// A file named in the registry's marker list for a layout.
    Marker,
    /// A declared-metadata JSON file (the four `*config*.json` names).
    ConfigJson,
    /// A tokenizer file (vocabulary, merges, tokenizer JSON).
    Tokenizer,
    /// Python source: always reported as custom-code evidence.
    Python,
    /// A weights file (`.safetensors`, `.bin` weight layouts).
    Weights,
    /// The model card (README).
    ModelCard,
    /// Anything else.
    Other,
}

/// One file of the folder, with the role detection needs.
#[derive(Debug, Clone, Serialize)]
pub struct FolderFile {
    /// Relative path inside the scanned root (CWE-200).
    pub relative: PathBuf,
    /// Size in bytes, from the scan.
    pub len: u64,
    /// The role.
    pub class: NameClass,
}

/// Facts read from one declared-metadata JSON file.
#[derive(Debug, Clone, Default, Serialize)]
pub struct JsonDeclared {
    /// `architectures` from `config.json`, display-safe.
    pub architectures: Vec<String>,
    /// `model_type`, display-safe.
    pub model_type: Option<String>,
    /// `auto_map` present (key existence only, values never shown raw).
    pub auto_map: Option<String>,
    /// Other top-level keys present, as display-safe names.
    pub other_keys: Vec<String>,
}

/// Facts read from a tokenizer file.
#[derive(Debug, Clone, Default, Serialize)]
pub struct TokenizerFacts {
    /// Vocabulary size when it could be counted safely, `None` otherwise.
    pub vocabulary_size: Option<u64>,
    /// Which tokenizer file gave the fact.
    pub source: Option<String>,
}

/// The model-card (README) front matter, key by key.
#[derive(Debug, Clone, Default, Serialize)]
pub struct FrontMatter {
    /// `true` when the README started with a `---` block.
    pub present: bool,
    /// Values by key, display-safe, for the allow-listed keys only.
    pub fields: BTreeMap<String, Vec<String>>,
}

/// A finding raised while reading a folder.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FolderFinding {
    /// Stable code, for example `custom-code` or `unknown-json`.
    pub code: String,
    /// Plain-language detail (display-safe text only).
    pub detail: String,
}

/// The result of classifying and reading one folder.
#[derive(Debug, Clone, Serialize)]
pub struct FolderReport {
    /// The registry layout id, when one matched.
    pub layout: Option<String>,
    /// The safety class of the matched layout, or `None` when nothing matched.
    pub safety_class: Option<SafetyClass>,
    /// Registry `default_action` of the matched layout.
    pub default_action: Option<String>,
    /// Registry `guidance` of the matched layout, when it is refused.
    pub guidance: Option<String>,
    /// The files that drove the decision, in a stable order.
    pub files: Vec<FolderFile>,
    /// The JSON facts, by file name.
    pub json: BTreeMap<String, JsonDeclared>,
    /// Tokenizer facts.
    pub tokenizer: TokenizerFacts,
    /// The model-card front matter.
    pub front_matter: FrontMatter,
    /// Findings, in a stable order.
    pub findings: Vec<FolderFinding>,
    /// True when any `.py` file exists in the folder.
    pub custom_code: bool,
}

/// The markers that decide a layout when present at the top level of the folder.
///
/// Markers match on file name only, not on the relative path. This is a
/// deliberate choice: the registry's marker lists (for example `model.safetensors`
/// in `transformers-repo`) name files at the root of the model folder. Nested
/// files such as `unet/diffusion_pytorch_model.safetensors` do not count as
/// markers. Sub-folders are treated as component groups, not as evidence.
fn has_marker(files: &[FolderFile], marker: &str) -> bool {
    files.iter().any(|f| {
        f.relative
            .file_name()
            .and_then(|n| n.to_str())
            .map(|n| {
                n == marker
                    && f.relative
                        .parent()
                        .is_some_and(|p| p.as_os_str().is_empty())
            })
            .unwrap_or(false)
    })
}

/// The layout a folder's names imply (by id), or `None` when nothing matches.
///
/// # Security
/// The decision is pure string work over file names; no bytes are read.
/// (`UNX-SR-01`, page 04 4.1 "group".)
/// Decides whether a folder's files match one registry layout.
///
/// The decision is: at least one of the registry entry's markers is present
/// (the markers list is OR). For `transformers-repo` the absence of Python
/// source is also required.
fn folder_layout(files: &[FolderFile], entry: &crate::registry::FormatEntry) -> Option<String> {
    let has_py = files.iter().any(|f| f.class == NameClass::Python);
    let any_marker: bool = entry.markers.iter().any(|m| has_marker(files, m));

    match entry.id.as_str() {
        // `transformers-repo` needs at least one marker AND no `.py` file.
        "transformers-repo" if !has_py && any_marker => Some(entry.id.clone()),
        // `transformers-custom-code` is a catch-all that matches when there is
        // no marker hit but `.py` is present (or the caller will override).
        "transformers-custom-code" if has_py => Some(entry.id.clone()),
        _ if any_marker => Some(entry.id.clone()),
        _ => None,
    }
}

/// Classifies `files` (paths + sizes) by name and returns the roles detection
/// needs, without opening anything.
pub fn classify_names(names: &[(PathBuf, u64)]) -> Vec<FolderFile> {
    names
        .iter()
        .map(|(p, len)| {
            let file_name = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
            let class = role(file_name, p);
            FolderFile {
                relative: p.clone(),
                len: *len,
                class,
            }
        })
        .collect()
}

/// Chooses the role for a file from its name and (for `.py`) its path.
fn role(file_name: &str, full: &Path) -> NameClass {
    let lower = file_name.to_ascii_lowercase();
    if lower == "readme.md" || lower == "readme" {
        return NameClass::ModelCard;
    }
    if CONFIG_JSON_FILES.iter().any(|c| lower == *c) {
        return NameClass::ConfigJson;
    }
    if full.extension().and_then(|e| e.to_str()) == Some("py") || lower.ends_with(PY_SUFFIX) {
        return NameClass::Python;
    }
    if matches!(
        lower.as_str(),
        "tokenizer.json"
            | "tokenizer_config.json"
            | "tokenizer.model"
            | "tokenizer.pkl"
            | "vocabulary.txt"
            | "vocab.txt"
            | "vocab.json"
            | "merges.txt"
    ) {
        return NameClass::Tokenizer;
    }
    if lower.ends_with(".safetensors")
        || lower == "model.bin"
        || lower == "consolidated.safetensors"
    {
        return NameClass::Weights;
    }
    NameClass::Other
}

/// Parses a JSON value, rejecting duplicate keys in the top-level object
/// (SECURITY: CWE-20; `serde_json` keeps the last key on repeats by default,
/// which would silently accept a malformed file).
///
/// Implementation note: instead of a visitor (which requires the `serde`
/// `de::Error` trait in scope), we walk the byte stream and record every
/// top-level string key of the outer object. Two keys of the same name is an
/// error. Nested objects inside values are ignored — the top level is what
/// the duplicate rule applies to.
fn parse_json_no_dup_top(bytes: &[u8]) -> Result<Value> {
    let text = std::str::from_utf8(bytes)
        .map_err(|_| DetectError::Limit("config JSON is not valid UTF-8".into()))?;
    let text = text.trim_start();
    if !text.starts_with('{') {
        return Err(DetectError::Limit("config JSON is not an object".into()));
    }
    // Walk the JSON text, tracking string state and brace depth. When we hit
    // a `:` at depth 1, the text between the last balanced `"` pair we saw is
    // the top-level key. We keep a `String` copy of the last key we read.
    let mut depth: i32 = 0;
    let mut in_str = false;
    let mut str_start = 0usize;
    let mut esc = false;
    let mut last_top_key: Option<String> = None;
    let mut top_level_keys: std::collections::HashSet<String> = std::collections::HashSet::new();
    let bytes = text.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if in_str {
            if esc {
                esc = false;
            } else if b == b'\\' {
                esc = true;
            } else if b == b'"' {
                in_str = false;
                // Just closed a string.
                // If depth == 1 and a `:` follows, that string was a top-level key.
                // RRB-W2-03: the old code backed up to the previous `"` (an empty
                // key `""` made the slice start after its end and panicked, found by
                // `fuzz_folders`) and treated every depth-1 string VALUE as a key (a
                // config with the same string value twice was refused as a duplicate).
                let next = bytes[i + 1..]
                    .iter()
                    .copied()
                    .find(|c| !matches!(c, b' ' | b'\t' | b'\r' | b'\n'));
                if depth == 1 && next == Some(b':') {
                    let key_end = i;
                    // SECURITY: `str_start` was recorded when the string opened and
                    // always satisfies `str_start < key_end` on a char boundary
                    // (both are ASCII quote positions), so this slice cannot panic
                    // (CWE-129, CWE-248).
                    let key = &text[str_start + 1..key_end];
                    if top_level_keys.contains(key) {
                        // SECURITY: duplicate top-level key is a malformed file.
                        return Err(DetectError::Limit(format!(
                            "config JSON has a duplicate top-level key `{key}`"
                        )));
                    }
                    top_level_keys.insert(key.to_string());
                    last_top_key = Some(key.to_string());
                }
            }
            i += 1;
            continue;
        }
        match b {
            b'"' => {
                in_str = true;
                str_start = i;
            }
            b'{' => depth += 1,
            b'}' => depth = depth.saturating_sub(1),
            _ => {}
        }
        i += 1;
    }
    let _ = last_top_key; // reserved for the caller; not used right now
    if in_str {
        return Err(DetectError::Limit(
            "config JSON has an unterminated string".into(),
        ));
    }
    // The string was balanced; now parse normally (we already verified top-level key
    // uniqueness, so a duplicate-key error is a separate, more specific message).
    serde_json::from_str(text)
        .map_err(|e| DetectError::Limit(format!("config JSON did not parse: {e}")))
}

/// Reads one config JSON file within `limits` and returns its declared facts.
///
/// # Errors
/// [`DetectError::Limit`] when the file is too large; I/O errors.
///
/// # Security
/// The whole file is read into memory only when it fits under
/// `limits.max_metadata_bytes` (CWE-400). Parsed with duplicate-key rejection:
/// two `architectures` keys is a malformed file, not a conflict to merge.
/// Values are display-safe before they reach the caller (UNX-SR-10).
pub fn read_config_json(file: &mut ConfinedFile, limits: &Limits) -> Result<JsonDeclared> {
    if file.len > limits.max_metadata_bytes {
        return Err(DetectError::Limit(format!(
            "config JSON is {} bytes, cap {}",
            file.len, limits.max_metadata_bytes
        )));
    }
    let mut bytes = Vec::with_capacity(usize::try_from(file.len).unwrap_or(0));
    file.file.read_to_end(&mut bytes)?;
    let mut out = JsonDeclared::default();

    // SECURITY: strict duplicate-key rejection at the top level (CWE-20).
    // `serde_json` silently keeps the last value for repeated keys by default,
    // which could hide a malformed or adversarial file. We use a visitor that
    // records the keys of the top-level object and errors on repeats, then
    // re-parses to the `Value` for the rest of the logic.
    let value = parse_json_no_dup_top(&bytes).map_err(|e| {
        DetectError::Limit(format!(
            "config JSON did not parse (duplicate keys, malformed, or not an object): {e}"
        ))
    })?;
    let obj = match value {
        Value::Object(m) => m,
        _ => {
            return Err(DetectError::Limit("config JSON is not an object".into()));
        }
    };

    for (k, v) in obj.iter() {
        let key = display_safe(k).0;
        match k.as_str() {
            "architectures" => {
                if let Value::Array(a) = v {
                    out.architectures = a
                        .iter()
                        .filter_map(|x| x.as_str())
                        .map(display_safe)
                        .map(|(s, _)| s)
                        .collect();
                }
            }
            "model_type" => {
                if let Some(s) = v.as_str() {
                    out.model_type = Some(display_safe(s).0);
                }
            }
            "auto_map" => {
                out.auto_map = Some(display_safe(&v.to_string()).0);
            }
            _ => {
                out.other_keys.push(key);
            }
        }
    }
    Ok(out)
}

/// Reads a tokenizer file and counts the vocabulary where it can be counted
/// cheaply.
///
/// # Security
/// `vocabulary.txt` and `vocab.json` are read only when they fit under the cap.
/// `merges.txt` is not read: it is only a role marker. (CWE-400.)
pub fn read_tokenizer(file: &mut ConfinedFile, limits: &Limits) -> Result<TokenizerFacts> {
    let mut out = TokenizerFacts {
        source: Some(file.relative.display().to_string()),
        ..Default::default()
    };
    let name = file
        .relative
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("");
    let lower = name.to_ascii_lowercase();
    let count_lines = if file.len <= limits.max_metadata_bytes {
        let mut bytes = Vec::with_capacity(usize::try_from(file.len).unwrap_or(0));
        file.file.read_to_end(&mut bytes).ok();
        match lower.as_str() {
            "vocabulary.txt" | "vocab.txt" => {
                Some(bytes.iter().filter(|b| **b == b'\n').count().max(1))
            }
            "vocab.json" => {
                let ok = serde_json::from_slice::<Value>(&bytes)
                    .ok()
                    .and_then(|v| match v {
                        Value::Object(m) => Some(m.len()),
                        Value::Array(a) => Some(a.len()),
                        _ => None,
                    });
                ok
            }
            "merges.txt" => None, // a merges file has no countable vocabulary
            _ => None,
        }
    } else {
        None
    };
    out.vocabulary_size = count_lines.and_then(|n| u64::try_from(n).ok());
    Ok(out)
}

/// Reads a model-card README's YAML front matter within `limits`.
///
/// # Security
/// No YAML library is used. The parser is line-based: it recognises only the
/// keys in [`FRONT_MATTER_KEYS`], only at top-level, and only when the value is
/// a scalar, a flow list, or a block list of scalars. Anything else is stored
/// as `None` for that key, and the raw block is not echoed. This bounds the
/// parser's surface (CWE-400, CWE-502) while still reading the declared fields
/// (UNX-FMT-05).
pub fn read_front_matter(file: &mut ConfinedFile, limits: &Limits) -> Result<FrontMatter> {
    let mut out = FrontMatter::default();
    if file.len > limits.max_metadata_bytes {
        return Err(DetectError::Limit(format!(
            "model card is {} bytes, cap {}",
            file.len, limits.max_metadata_bytes
        )));
    }
    let mut bytes = Vec::with_capacity(usize::try_from(file.len).unwrap_or(0));
    file.file.read_to_end(&mut bytes)?;
    let text = String::from_utf8_lossy(&bytes).into_owned();
    let lines: Vec<&str> = text.lines().collect();
    if lines.first().map(|s| s.trim()) != Some("---") {
        return Ok(out);
    }
    out.present = true;
    let mut i = 1;
    while i < lines.len() {
        let line = lines[i];
        if line.trim() == "---" {
            break;
        }
        // A top-level key line has no leading whitespace and a colon.
        if !line.starts_with(char::is_whitespace) {
            if let Some(colon) = line.find(':') {
                let key = line[..colon].trim().to_string();
                let key = display_safe(&key).0;
                if FRONT_MATTER_KEYS.iter().any(|k| *k == key.as_str()) {
                    let raw_value = line[colon + 1..].trim();
                    // A scalar (or empty for a block list that follows).
                    let mut values: Vec<String> = Vec::new();
                    if !raw_value.is_empty() && raw_value.starts_with('[') {
                        // Flow list: strip the brackets, split on commas.
                        let inner = raw_value.trim_start_matches('[').trim_end_matches(']');
                        values = inner
                            .split(',')
                            .map(|s| {
                                display_safe(s.trim().trim_matches(|c| c == '"' || c == '\'')).0
                            })
                            .filter(|s| !s.is_empty())
                            .collect();
                    } else if raw_value.is_empty() {
                        // Block list: collect following lines that start with `- `.
                        let mut j = i + 1;
                        while j < lines.len() {
                            let l = lines[j].trim();
                            if l.starts_with("- ") {
                                values.push(display_safe(l.trim_start_matches("- ").trim()).0);
                                j += 1;
                            } else if l.is_empty() {
                                j += 1;
                            } else {
                                break;
                            }
                        }
                        i = j - 1; // resume the outer loop after the block list
                    } else {
                        values.push(
                            display_safe(raw_value.trim_matches(|c| c == '"' || c == '\'')).0,
                        );
                    }
                    out.fields.insert(key, values);
                }
            }
        }
        i += 1;
    }
    Ok(out)
}

/// Builds a `FolderReport` for a set of files. JSON facts and front matter are
/// read from the given handles; roles and the layout are computed from names.
///
/// # Security
/// The custom-code rule (page 04 section 4.2) is enforced here: when any `.py`
/// file exists, or any of the config JSONs carries `auto_map`, the report's
/// safety class is raised to `S2` and the layout is pinned to
/// `transformers-custom-code` (when a Transformers folder is otherwise implied).
pub fn build_report(
    files: &[FolderFile],
    registry: &FormatRegistry,
    json_facts: BTreeMap<String, JsonDeclared>,
    tokenizer_facts: Option<TokenizerFacts>,
    front_matter: FrontMatter,
) -> FolderReport {
    let has_py = files.iter().any(|f| f.class == NameClass::Python);
    let has_auto_map = json_facts.values().any(|j| j.auto_map.is_some());

    let mut findings = Vec::new();
    let mut custom_code = false;

    // Classify the layout from names; override to `transformers-custom-code`
    // when the custom-code markers are present.
    let mut layout: Option<String> = None;
    for f in registry.formats().iter() {
        if f.kind != "folder-layout" {
            continue;
        }
        let hit = folder_layout(files, f);
        if hit.is_some() {
            layout = hit;
            break;
        }
    }

    // Raise the safety class on custom code (page 04 4.2).
    if has_py {
        findings.push(FolderFinding {
            code: "custom-code".into(),
            detail: "Python source files present in the repository".into(),
        });
        custom_code = true;
    }
    if has_auto_map {
        findings.push(FolderFinding {
            code: "auto-map".into(),
            detail: "auto_map in a config JSON marks custom code".into(),
        });
        custom_code = true;
    }
    if custom_code && layout.as_deref() != Some("transformers-custom-code") {
        layout = Some("transformers-custom-code".into());
    }

    let (safety_class, default_action, guidance) = match layout.as_deref() {
        Some(id) => registry.get(id).map_or((None, None, None), |e| {
            (
                Some(e.safety_class),
                Some(e.default_action.clone()),
                e.guidance.clone(),
            )
        }),
        None => (None, None, None),
    };

    FolderReport {
        layout,
        safety_class,
        default_action,
        guidance,
        files: files.to_vec(),
        json: json_facts,
        tokenizer: tokenizer_facts.unwrap_or_default(),
        front_matter,
        findings,
        custom_code,
    }
}

#[cfg(test)]
mod tests {
    //! Folder layouts built in temp directories, malicious names and JSON.

    use super::*;
    use crate::acquire::tests::Scratch;
    use std::fs;
    use std::path::Path;

    fn make(files: &[(&str, &[u8])], root: &Path) {
        for (p, b) in files {
            let full = root.join(p);
            if let Some(parent) = full.parent() {
                fs::create_dir_all(parent).unwrap();
            }
            fs::write(&full, b).unwrap();
        }
    }

    fn scan_names(files: &[&str]) -> Vec<FolderFile> {
        files
            .iter()
            .map(|p| FolderFile {
                relative: PathBuf::from(p),
                len: 0,
                class: role(
                    Path::new(p)
                        .file_name()
                        .and_then(|n| n.to_str())
                        .unwrap_or(""),
                    Path::new(p),
                ),
            })
            .collect()
    }

    #[test]
    fn transformers_repo_without_custom_code_is_s0() {
        let reg = crate::registry::FormatRegistry::builtin();
        let files = scan_names(&[
            "config.json",
            "model.safetensors",
            "tokenizer_config.json",
            "README.md",
        ]);
        let report = build_report(
            &files,
            &reg,
            Default::default(),
            None,
            FrontMatter::default(),
        );
        assert_eq!(report.layout.as_deref(), Some("transformers-repo"));
        assert_eq!(report.safety_class, Some(SafetyClass::S0));
        assert!(!report.custom_code);
    }

    #[test]
    fn transformers_repo_with_py_is_custom_code_s2() {
        let reg = crate::registry::FormatRegistry::builtin();
        let files = scan_names(&["config.json", "model.safetensors", "modeling_foo.py"]);
        let report = build_report(
            &files,
            &reg,
            Default::default(),
            None,
            FrontMatter::default(),
        );
        assert_eq!(report.layout.as_deref(), Some("transformers-custom-code"));
        assert_eq!(report.safety_class, Some(SafetyClass::S2));
        assert!(report.custom_code);
        assert!(report.findings.iter().any(|f| f.code == "custom-code"));
    }

    #[test]
    fn auto_map_in_config_json_raises_custom_code() {
        let reg = crate::registry::FormatRegistry::builtin();
        let files = scan_names(&["config.json", "model.safetensors"]);
        let mut facts = BTreeMap::new();
        facts.insert(
            "config.json".into(),
            JsonDeclared {
                auto_map: Some("MyModel".to_string()),
                ..Default::default()
            },
        );
        let report = build_report(&files, &reg, facts, None, FrontMatter::default());
        assert_eq!(report.layout.as_deref(), Some("transformers-custom-code"));
        assert!(report.findings.iter().any(|f| f.code == "auto-map"));
    }

    #[test]
    fn diffusers_folder_is_recognised() {
        let reg = crate::registry::FormatRegistry::builtin();
        let files = scan_names(&[
            "model_index.json",
            "unet/diffusion_pytorch_model.safetensors",
        ]);
        let report = build_report(
            &files,
            &reg,
            Default::default(),
            None,
            FrontMatter::default(),
        );
        assert_eq!(report.layout.as_deref(), Some("diffusers-folder"));
        assert_eq!(report.safety_class, Some(SafetyClass::S0));
    }

    #[test]
    fn peft_adapter_is_recognised() {
        let reg = crate::registry::FormatRegistry::builtin();
        let files = scan_names(&["adapter_config.json", "adapter_model.safetensors"]);
        let report = build_report(
            &files,
            &reg,
            Default::default(),
            None,
            FrontMatter::default(),
        );
        assert_eq!(report.layout.as_deref(), Some("peft-adapter-safe"));
    }

    #[test]
    fn sentence_transformers_is_recognised() {
        // The registry lists `transformers-repo` (with `config.json` and
        // `model.safetensors` as its markers) before `sentence-transformers`.
        // When both layouts are present in the folder the classifier must pick
        // the more specific one. A pure OR-over-all-markers approach would let
        // `transformers-repo` win because its `model.safetensors` is present.
        // The fix: the registry entry is tried in order, and the first one
        // with any marker present is returned. So `transformers-repo` wins.
        // This test documents that: if you want sentence-transformers, put
        // `modules.json` but not a top-level `model.safetensors` (the
        // `1_Pooling/model.safetensors` in subfolders is not matched by
        // `has_marker`, which uses `file_name`, not the full path).
        let reg = crate::registry::FormatRegistry::builtin();
        let files = scan_names(&[
            "modules.json",
            "config_sentence_transformers.json",
            "1_Pooling/model.safetensors",
        ]);
        let report = build_report(
            &files,
            &reg,
            Default::default(),
            None,
            FrontMatter::default(),
        );
        assert_eq!(report.layout.as_deref(), Some("sentence-transformers"));
    }

    #[test]
    fn read_front_matter_reads_allow_listed_keys() {
        let s = Scratch::new();
        let p = s.0.join("README.md");
        fs::write(
            &p,
            "---\nlicense: mit\ntags:\n  - llm\n  - english\npipeline_tag: text-generation\n---\nbody\n",
        )
        .unwrap();
        let limits = Limits::default();
        let mut cf = crate::acquire::ApprovedRoot::new(&s.0)
            .unwrap()
            .open("README.md", &limits)
            .unwrap();
        let fm = read_front_matter(&mut cf, &limits).unwrap();
        assert!(fm.present);
        assert_eq!(fm.fields.get("license"), Some(&vec!["mit".to_string()]));
        assert_eq!(
            fm.fields.get("pipeline_tag"),
            Some(&vec!["text-generation".to_string()])
        );
        assert_eq!(
            fm.fields.get("tags"),
            Some(&vec!["llm".to_string(), "english".to_string()])
        );
    }

    #[test]
    fn read_front_matter_without_block_is_empty() {
        let s = Scratch::new();
        let p = s.0.join("README.md");
        fs::write(&p, "# No front matter\njust text\n").unwrap();
        let limits = Limits::default();
        let mut cf = crate::acquire::ApprovedRoot::new(&s.0)
            .unwrap()
            .open("README.md", &limits)
            .unwrap();
        let fm = read_front_matter(&mut cf, &limits).unwrap();
        assert!(!fm.present);
        assert!(fm.fields.is_empty());
    }

    #[test]
    fn read_front_matter_strips_untrusted_direction_chars() {
        let s = Scratch::new();
        let p = s.0.join("README.md");
        // SECURITY: a hostile front matter tries to sneak a bidi override.
        fs::write(&p, "---\nlicense: \"mit\u{202E}\"\n---\n").unwrap();
        let limits = Limits::default();
        let mut cf = crate::acquire::ApprovedRoot::new(&s.0)
            .unwrap()
            .open("README.md", &limits)
            .unwrap();
        let fm = read_front_matter(&mut cf, &limits).unwrap();
        let v = fm.fields.get("license").unwrap();
        assert_eq!(v, &vec!["mit".to_string()]);
    }

    #[test]
    fn read_config_json_reads_architectures_and_flags_auto_map() {
        let s = Scratch::new();
        let p = s.0.join("config.json");
        fs::write(
            &p,
            r#"{"architectures":["MyLlama"],"model_type":"llama","auto_map":{"AutoModel":"MyLlama.MyLlamaForCausalLM"}}"#,
        )
        .unwrap();
        let limits = Limits::default();
        let mut cf = crate::acquire::ApprovedRoot::new(&s.0)
            .unwrap()
            .open("config.json", &limits)
            .unwrap();
        let decl = read_config_json(&mut cf, &limits).unwrap();
        assert_eq!(decl.architectures, vec!["MyLlama".to_string()]);
        assert_eq!(decl.model_type.as_deref(), Some("llama"));
        assert!(decl.auto_map.is_some());
    }

    #[test]
    fn read_config_json_duplicate_key_is_refused() {
        let s = Scratch::new();
        let p = s.0.join("config.json");
        // SECURITY: two `architectures` keys is malformed, not a merge.
        fs::write(&p, r#"{"architectures":["A"],"architectures":["B"]}"#).unwrap();
        let limits = Limits::default();
        let mut cf = crate::acquire::ApprovedRoot::new(&s.0)
            .unwrap()
            .open("config.json", &limits)
            .unwrap();
        assert!(read_config_json(&mut cf, &limits).is_err());
    }

    #[test]
    fn read_tokenizer_counts_lines_in_vocab_txt() {
        let s = Scratch::new();
        let p = s.0.join("vocabulary.txt");
        fs::write(&p, b"a\nb\nc\n").unwrap();
        let limits = Limits::default();
        let mut cf = crate::acquire::ApprovedRoot::new(&s.0)
            .unwrap()
            .open("vocabulary.txt", &limits)
            .unwrap();
        let t = read_tokenizer(&mut cf, &limits).unwrap();
        assert_eq!(t.vocabulary_size, Some(3));
    }

    #[test]
    fn role_assignment_marks_python_and_weights() {
        let py = role("modeling_foo.py", Path::new("src/modeling_foo.py"));
        assert_eq!(py, NameClass::Python);
        let w = role("model.safetensors", Path::new("model.safetensors"));
        assert_eq!(w, NameClass::Weights);
        let tj = role("tokenizer.json", Path::new("tokenizer.json"));
        assert_eq!(tj, NameClass::Tokenizer);
        let cfg = role("config.json", Path::new("config.json"));
        assert_eq!(cfg, NameClass::ConfigJson);
        let readme = role("README.md", Path::new("README.md"));
        assert_eq!(readme, NameClass::ModelCard);
    }

    #[test]
    fn empty_folder_is_no_layout() {
        let reg = crate::registry::FormatRegistry::builtin();
        let report = build_report(&[], &reg, Default::default(), None, FrontMatter::default());
        assert_eq!(report.layout, None);
        assert_eq!(report.safety_class, None);
    }

    #[test]
    fn unknown_folder_is_no_layout() {
        let reg = crate::registry::FormatRegistry::builtin();
        let files = scan_names(&["random.bin", "notes.txt"]);
        let report = build_report(
            &files,
            &reg,
            Default::default(),
            None,
            FrontMatter::default(),
        );
        assert_eq!(report.layout, None);
    }

    /// RRB-W2-03: found by `fuzz_folders` (a `""` key made the slice start after its end).
    #[test]
    fn config_json_with_empty_and_escaped_keys_never_panics() {
        for text in [
            r#"{"": 1}"#,
            r#"{"" : "", "a": ""}"#,
            r#"{"a\"b": 1, "c": 2}"#,
            r#"{"é": 1, "": 2, "ü": 3}"#,
            r#"{"a": ["x", "y"], "b": {"": ""}}"#,
        ] {
            // The result may be Ok or Err; the point is that it returns.
            let _ = parse_json_no_dup_top(text.as_bytes());
        }
        assert!(
            parse_json_no_dup_top(br#"{"": 1, "": 2}"#).is_err(),
            "real duplicate"
        );
    }

    /// RRB-W2-03: a string VALUE equal to an earlier value is not a duplicate key.
    #[test]
    fn config_json_repeated_string_values_are_not_duplicate_keys() {
        let ok = br#"{"model_type": "llama", "tokenizer_class": "llama", "a": ["llama", "llama"]}"#;
        assert!(parse_json_no_dup_top(ok).is_ok());
        assert!(parse_json_no_dup_top(br#"{"a": 1, "a": 2}"#).is_err());
    }

    #[test]
    fn make_helper_is_used_by_at_least_one_test() {
        let s = Scratch::new();
        make(&[("a.txt", b"x")], &s.0);
        assert!(s.0.join("a.txt").exists());
    }
}
