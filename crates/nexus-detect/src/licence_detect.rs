// =============================================================================
// File: crates/nexus-detect/src/licence_detect.rs
// Security: NIST SP 800-53 SI-10, AC-3, AU-3; CWE-20, CWE-22, CWE-59, CWE-116,
//           CWE-400, CWE-532, CWE-770; OWASP ASVS L2 V5.1, V12.3.
// Purpose: Licence detection across every model format NEXUS reads (D31,
//          P2P-AI page 12 section 2.5; nexus-engine "Next priorities #7").
//          One resolver turns several pieces of evidence into ONE licence id
//          from `registry/unx-license-flags.json` or `unknown`:
//            - weight-file headers: GGUF `general.license`, safetensors
//              `modelspec.license`, ONNX `metadata_props` `license`/`licence`;
//            - the model card (README.md YAML front matter `license:`);
//            - licence text files beside the weights (LICENSE, LICENCE,
//              COPYING, LICENSE.md/.txt), identified by stable phrases;
//            - an Ollama licence layer text (same phrase table);
//            - a NEXUS `.nxm` component record (fed by nexus-ollama, which owns
//              the composite parser; this module only resolves the strings);
//            - a user's project (LICENSE + package.json / Cargo.toml /
//              pyproject.toml `license`), used by P2P-AI to *suggest* the
//              accepted licence set; the user still confirms it.
// Inputs:  Paths chosen by the user and the bytes of a few small, fixed-name
//          files. Everything read is untrusted.
// Outputs: `LicenceDetection` records: plain data, serialisable to JSON, with
//          no local paths (file names only) and bounded, display-safe strings.
// Trust boundary: model folders, project folders and model metadata.
// Security controls:
//   - Fail closed (CWE-20): an unmapped id, an unparsable SPDX expression, two
//     sources that disagree, or two different licence texts in one file give
//     `unknown` (with `conflict: true` where sources disagree), never a
//     permissive default. P2P-AI turns `unknown` into `licence_unknown` and a
//     conflict into `licence_conflict`.
//   - A text that quotes a plain licence and adds limits of its own is never
//     read as the plain one (CWE-863, LTX-E26, `LIMIT_PHRASES`).
//   - No raw metadata string is trusted as an id (CWE-116): every declaration
//     goes through the registry and the SPDX aggregator.
//   - Bounded reads (CWE-400/CWE-770): each text file is capped at
//     `MAX_TEXT_BYTES`, the evidence list at `MAX_EVIDENCE`, declarations at
//     `MAX_DECLARED_CHARS`.
//   - Path safety (CWE-22/CWE-59): only fixed file names are joined to the
//     folder the caller chose; symbolic links and non-regular files are
//     skipped (checked with `symlink_metadata`, then re-checked on the handle).
//   - No content in reports (CWE-532): only the licence id, the declared
//     string (display-safe, truncated) and the evidence class are kept; the
//     licence text itself is never copied into the record.
//   - Nothing is executed, unpickled or rendered (`UNX-SR-01`); pickle
//     checkpoints (.bin/.pt/.pth/.ckpt) are never opened, their licence comes
//     only from the folder's model card and licence files.
// This module does NOT give legal advice. It states what the files declare.
// Dependencies: serde (already pinned by the workspace); the existing bounded
//          header readers of this crate. No new crate.
// =============================================================================

//! Format-wide licence detection (D31).

use std::fs::{self, File};
use std::io::{Read, Seek};
use std::path::Path;

use serde::Serialize;

use crate::acquire::Limits;
use crate::license_aggregate::{aggregate_expression, restriction_flags_for};
use crate::record::Vocabulary;
use crate::text::display_safe;

/// Largest licence text, model card or package manifest read (256 KiB, CWE-400).
pub const MAX_TEXT_BYTES: u64 = 256 * 1024;
/// Largest number of evidence items one detection keeps (CWE-770).
pub const MAX_EVIDENCE: usize = 32;
/// Longest declared string kept as evidence (characters).
pub const MAX_DECLARED_CHARS: usize = 200;

/// Fixed licence-file names looked for in a folder (exact, case-insensitive).
pub const LICENCE_FILE_NAMES: &[&str] = &[
    "license",
    "license.md",
    "license.txt",
    "licence",
    "licence.md",
    "licence.txt",
    "copying",
    "copying.md",
    "copying.txt",
    "license-model",
    "license_model",
];

/// Where a piece of licence evidence came from, strongest first.
///
/// The order is the precedence the resolver uses when sources agree; when two
/// *declared* sources disagree the result is a conflict (fail closed).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum LicenceSource {
    /// A NEXUS `.nxm` component licence record (authoritative for NEXUS files).
    NxmComponent,
    /// A licence declared in the weight file header (GGUF, safetensors, ONNX).
    WeightHeader,
    /// The model card front matter (`license:` in README.md).
    ModelCard,
    /// An Ollama `application/vnd.ollama.image.license` layer.
    OllamaLayer,
    /// A licence text file beside the weights, identified by phrases.
    LicenceFile,
    /// A project package manifest (package.json, Cargo.toml, pyproject.toml).
    PackageManifest,
    /// The record NEXUS's own model fetcher leaves in a folder ([`FETCH_RECORD`], LTX-E34).
    FetchRecord,
}

impl LicenceSource {
    /// Stable snake-case label (matches the serde form).
    pub fn label(self) -> &'static str {
        match self {
            Self::NxmComponent => "nxm_component",
            Self::WeightHeader => "weight_header",
            Self::ModelCard => "model_card",
            Self::OllamaLayer => "ollama_layer",
            Self::LicenceFile => "licence_file",
            Self::PackageManifest => "package_manifest",
            Self::FetchRecord => "fetch_record",
        }
    }
}

/// One piece of evidence: a source, the file it came from and what it says.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct LicenceEvidence {
    /// Where it came from.
    pub source: LicenceSource,
    /// File name only (never a full path, CWE-200), for example `README.md`.
    pub file: String,
    /// The declared string or the matched licence family, display-safe and
    /// truncated to [`MAX_DECLARED_CHARS`]. Kept whole as evidence.
    pub declared: String,
    /// The registry id this evidence resolves to, or `unknown`.
    pub id: String,
}

/// The resolved licence of one model, folder, file or project.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct LicenceDetection {
    /// One registry id, or `unknown`.
    pub id: String,
    /// The SPDX id of `id` from the registry (`NOASSERTION` for unknown).
    pub spdx: String,
    /// Registry flags of `id` (`unknown` when unresolved).
    pub flags: Vec<String>,
    /// Page 03 restriction flags (`non-commercial`, `share-alike`, ...).
    pub restriction_flags: Vec<String>,
    /// The source that decided `id`, when one did.
    pub decided_by: Option<LicenceSource>,
    /// True when two declared sources named different licences (fail closed:
    /// `id` is then `unknown`). P2P-AI maps this to `licence_conflict`.
    pub conflict: bool,
    /// Every piece of evidence considered, strongest first (bounded).
    pub evidence: Vec<LicenceEvidence>,
    /// Plain-language notes (for example why a source was skipped).
    pub notes: Vec<String>,
}

/// Phrase fingerprints for licence texts, most specific first.
///
/// Every entry is `(registry id, phrases that must ALL appear)`. Phrases are
/// matched on lower-cased text with whitespace collapsed. The order matters:
/// AGPL and LGPL before GPL, the NC/SA Creative Commons variants before plain
/// CC-BY, BSD-3 needs the "neither the name" clause.
const TEXT_FINGERPRINTS: &[(&str, &[&str])] = &[
    (
        "agpl-3.0",
        &["gnu affero general public license", "version 3"],
    ),
    (
        "lgpl-3.0",
        &["gnu lesser general public license", "version 3"],
    ),
    ("gpl-3.0", &["gnu general public license", "version 3"]),
    ("apache-2.0", &["apache license", "version 2.0"]),
    ("mit", &["permission is hereby granted, free of charge"]),
    (
        "bsd-3-clause",
        &[
            "redistribution and use in source and binary forms",
            "neither the name of",
        ],
    ),
    ("cc0-1.0", &["cc0 1.0 universal"]),
    (
        "cc-by-nc-sa-4.0",
        &["attribution-noncommercial-sharealike 4.0"],
    ),
    ("cc-by-nc-4.0", &["attribution-noncommercial 4.0"]),
    ("cc-by-sa-4.0", &["attribution-sharealike 4.0"]),
    ("cc-by-4.0", &["attribution 4.0 international"]),
    ("openrail++", &["openrail++"]),
    ("creativeml-openrail-m", &["creativeml open rail-m"]),
    ("llama3.2", &["llama 3.2 community license"]),
    // LIC-11 (2026-12-05): phrases copied from the published texts (Meta
    // llama-models repo, Qwen/DeepSeek/Stability/Mistral licence files).
    ("llama3.1", &["llama 3.1 community license"]),
    ("llama3.3", &["llama 3.3 community license"]),
    ("llama4", &["llama 4 community license"]),
    ("qwen-research", &["qwen research license agreement"]),
    ("qwen", &["qwen license agreement"]),
    (
        "stabilityai-ai-community",
        &["stability ai community license agreement"],
    ),
    ("deepseek", &["deepseek license agreement"]),
    ("mrl", &["mistral ai research license"]),
    ("mnpl-0.1", &["mistral ai non-production license"]),
    // LTX-E26 (2026-12-26): titles of LICENSE-2 and LICENSE-2_x in the Lightricks/LTX-2 repository.
    ("ltx-2-community", &["ltx-2 community license agreement"]),
    ("ltx-2x-community", &["ltx-2.x community license agreement"]),
    ("gemma", &["gemma terms of use"]),
    (
        "flux-1-dev-non-commercial-license",
        &["flux.1 [dev] non-commercial license"],
    ),
];

/// Licence families that commonly embed other families' phrases inside their
/// own text (a GPL text quotes "GNU General Public License" in the LGPL/AGPL
/// texts, CC-BY-NC-SA contains "Attribution"). When one of these keys matches,
/// the listed ids are not counted as a second, conflicting match.
const SUBSUMES: &[(&str, &[&str])] = &[
    ("agpl-3.0", &["gpl-3.0"]),
    ("lgpl-3.0", &["gpl-3.0"]),
    (
        "cc-by-nc-sa-4.0",
        &["cc-by-4.0", "cc-by-sa-4.0", "cc-by-nc-4.0"],
    ),
    ("cc-by-nc-4.0", &["cc-by-4.0"]),
    ("cc-by-sa-4.0", &["cc-by-4.0"]),
    // The LTX-2.x agreement names the Apache licence of the CODE; the weights are not under it.
    ("ltx-2x-community", &["apache-2.0"]),
];

/// Licences without limits on who may use a work or for what. A text is read as one of these only when it holds
/// none of the [`LIMIT_PHRASES`].
const PLAIN_LICENCES: &[&str] = &[
    "apache-2.0",
    "mit",
    "bsd-3-clause",
    "cc0-1.0",
    "cc-by-4.0",
    "cc-by-sa-4.0",
];

/// Phrases of licences that limit who may use a work or for what. None of the plain licences contains one.
///
/// # Security
/// CWE-863: "community" and "modified" licences quote a plain licence and add limits. Before 2026-12-26 the
/// LTX-2.x Community License was read as Apache-2.0 and the modified MIT licence of Kimi K2 as MIT, so an operator
/// who accepted only the plain licence would have been served such a model.
const LIMIT_PHRASES: &[&str] = &[
    "acceptable use policy",
    "annual revenue",
    "community license agreement",
    "materially modified",
    "modified mit license",
    "monthly active users",
    "monthly revenue",
    "non-commercial purpose",
    "research purposes only",
    "use-based restrictions",
    "use restrictions",
];

/// Lower-cases and collapses whitespace so line wrapping does not matter.
fn normalise_text(text: &str) -> String {
    let mut out = String::with_capacity(text.len().min(MAX_TEXT_BYTES as usize));
    let mut last_space = false;
    for c in text.chars() {
        if c.is_whitespace() {
            if !last_space {
                out.push(' ');
            }
            last_space = true;
        } else {
            out.extend(c.to_lowercase());
            last_space = false;
        }
    }
    out
}

/// Identifies a licence text by its stable phrases.
///
/// Returns the registry id, or `None` when no family matches or when two
/// unrelated families match (a combined or edited text): the caller then
/// records `unknown` rather than guessing (CWE-20).
///
/// # Security
/// Linear substring search over at most [`MAX_TEXT_BYTES`] bytes; no regex,
/// no backtracking (CWE-1333, CWE-400).
pub fn identify_licence_text(text: &str) -> Option<&'static str> {
    let bounded = if text.len() > MAX_TEXT_BYTES as usize {
        // Truncate on a char boundary.
        let mut end = MAX_TEXT_BYTES as usize;
        while !text.is_char_boundary(end) {
            end -= 1;
        }
        &text[..end]
    } else {
        text
    };
    let norm = normalise_text(bounded);
    let mut hits: Vec<&'static str> = TEXT_FINGERPRINTS
        .iter()
        .filter(|(_, phrases)| phrases.iter().all(|p| norm.contains(p)))
        .map(|(id, _)| *id)
        .collect();
    // Remove families subsumed by a more specific hit.
    let subsumed: Vec<&str> = hits
        .iter()
        .flat_map(|h| {
            SUBSUMES
                .iter()
                .filter(move |(k, _)| k == h)
                .flat_map(|(_, v)| v.iter().copied())
        })
        .collect();
    hits.retain(|h| !subsumed.contains(h));
    match hits.as_slice() {
        // SECURITY: a plain licence plus limits of its own is another licence: no guess (CWE-863, CWE-20).
        [one] if PLAIN_LICENCES.contains(one) && LIMIT_PHRASES.iter().any(|p| norm.contains(p)) => {
            None
        }
        [one] => Some(*one),
        _ => None,
    }
}

/// Truncates a declaration for evidence and makes it display-safe.
fn evidence_text(raw: &str) -> String {
    let safe = display_safe(raw.trim()).0;
    safe.chars().take(MAX_DECLARED_CHARS).collect()
}

/// Resolves one declared licence string to a registry id or `unknown`.
///
/// A single id (any case, SPDX or registry spelling) maps directly. A full SPDX
/// expression is aggregated: it resolves to one id only when every part maps
/// to the SAME registry id (for example `MIT OR mit`); a real multi-licence
/// expression stays `unknown` here because no single id describes it, and the
/// whole expression is kept as evidence (P2P-AI's resolver evaluates such
/// expressions part by part). Hugging Face's `other` and empty strings are
/// `unknown`.
pub fn resolve_declared(vocab: &Vocabulary, declared: &str) -> String {
    let d = declared.trim();
    if d.is_empty() || d.eq_ignore_ascii_case("other") || d.eq_ignore_ascii_case("unknown") {
        return "unknown".to_string();
    }
    if d.len() > crate::license_aggregate::MAX_EXPRESSION_BYTES {
        return "unknown".to_string();
    }
    if let Some((id, _)) = vocab.licenses.get(&d.to_ascii_lowercase()) {
        return id.clone();
    }
    let agg = aggregate_expression(vocab, d);
    if agg.valid && agg.unknown_parts.is_empty() && agg.licenses.len() == 1 {
        return agg.licenses[0].clone();
    }
    "unknown".to_string()
}

/// Registry lookup: (spdx, flags) for a registry id.
fn registry_entry(vocab: &Vocabulary, id: &str) -> (String, Vec<String>) {
    if id == "unknown" {
        return ("NOASSERTION".to_string(), vec!["unknown".to_string()]);
    }
    let flags = vocab
        .licenses
        .get(id)
        .map(|(_, f)| f.clone())
        .unwrap_or_else(|| vec!["unknown".to_string()]);
    let spdx = registry_spdx(id).unwrap_or("NOASSERTION").to_string();
    (spdx, flags)
}

/// The SPDX id of a registry id, from [`SPDX_TABLE`] (which a unit test checks
/// against `registry/unx-license-flags.json`, so it cannot drift silently).
fn registry_spdx(id: &str) -> Option<&'static str> {
    SPDX_TABLE.iter().find(|(i, _)| *i == id).map(|(_, s)| *s)
}

/// Registry id -> SPDX id, mirrored from `registry/unx-license-flags.json`
/// (checked by a unit test so a registry change fails the build's tests).
const SPDX_TABLE: &[(&str, &str)] = &[
    ("apache-2.0", "Apache-2.0"),
    ("mit", "MIT"),
    ("bsd-3-clause", "BSD-3-Clause"),
    ("cc0-1.0", "CC0-1.0"),
    ("cc-by-4.0", "CC-BY-4.0"),
    ("cc-by-sa-4.0", "CC-BY-SA-4.0"),
    ("cc-by-nc-4.0", "CC-BY-NC-4.0"),
    ("cc-by-nc-sa-4.0", "CC-BY-NC-SA-4.0"),
    ("creativeml-openrail-m", "LicenseRef-CreativeML-OpenRAIL-M"),
    ("openrail++", "LicenseRef-OpenRAIL++"),
    ("llama3.2", "LicenseRef-Llama-3.2-Community"),
    ("gemma", "LicenseRef-Gemma-Terms"),
    (
        "flux-1-dev-non-commercial-license",
        "LicenseRef-FLUX.1-dev-NC",
    ),
    ("agpl-3.0", "AGPL-3.0-or-later"),
    ("gpl-3.0", "GPL-3.0-or-later"),
    ("lgpl-3.0", "LGPL-3.0-or-later"),
    ("llama3.1", "LicenseRef-Llama-3.1-Community"),
    ("llama3.3", "LicenseRef-Llama-3.3-Community"),
    ("llama4", "LicenseRef-Llama-4-Community"),
    ("qwen", "LicenseRef-Qwen-License"),
    ("qwen-research", "LicenseRef-Qwen-Research-License"),
    (
        "stabilityai-ai-community",
        "LicenseRef-Stability-AI-Community",
    ),
    ("deepseek", "LicenseRef-DeepSeek-License"),
    ("mrl", "LicenseRef-Mistral-Research-License"),
    ("mnpl-0.1", "LicenseRef-MNPL-0.1"), // P2P-AI ADR-056 (2026-12-08)
    ("ltx-2-community", "LicenseRef-LTX-2-Community"), // LTX-E26 (2026-12-26)
    ("ltx-2x-community", "LicenseRef-LTX-2.x-Community"),
    ("unknown", "NOASSERTION"),
];

/// Resolves a list of evidence into one licence (the core rule, pure).
///
/// Rules, in order:
/// 1. Evidence is sorted strongest source first and capped at [`MAX_EVIDENCE`].
/// 2. Evidence that resolved to `unknown` does not decide anything, but it is
///    kept for the audit trail.
/// 3. If all resolved evidence names the same id, that id wins and the
///    strongest source that named it is `decided_by`.
/// 4. If two resolved items name different ids, the result is `unknown` with
///    `conflict: true` (fail closed, CWE-20). The exception: an `.nxm`
///    component record is authoritative for a NEXUS file and decides alone,
///    because NEXUS signs/derives it from the original source's evidence; a
///    disagreeing weaker source is noted, not silently dropped.
/// 5. No resolved evidence: `unknown`, `conflict: false`.
pub fn resolve_evidence(
    vocab: &Vocabulary,
    mut evidence: Vec<LicenceEvidence>,
) -> LicenceDetection {
    let mut notes = Vec::new();
    evidence.sort_by_key(|e| e.source);
    if evidence.len() > MAX_EVIDENCE {
        notes.push(format!(
            "evidence capped at {MAX_EVIDENCE} items ({} offered)",
            evidence.len()
        ));
        evidence.truncate(MAX_EVIDENCE);
    }
    let resolved: Vec<&LicenceEvidence> = evidence.iter().filter(|e| e.id != "unknown").collect();
    let mut ids: Vec<&str> = resolved.iter().map(|e| e.id.as_str()).collect();
    ids.sort_unstable();
    ids.dedup();

    let (id, decided_by, conflict) = match (ids.len(), resolved.first()) {
        (0, _) | (_, None) => ("unknown".to_string(), None, false),
        (1, Some(first)) => (first.id.clone(), Some(first.source), false),
        (_, Some(first)) if first.source == LicenceSource::NxmComponent => {
            notes.push(format!(
                "weaker sources disagree with the .nxm component record ({}); the record decides",
                ids.join(", ")
            ));
            (first.id.clone(), Some(first.source), false)
        }
        _ => {
            notes.push(format!("sources disagree: {}", ids.join(", ")));
            ("unknown".to_string(), None, true)
        }
    };
    let (spdx, flags) = registry_entry(vocab, &id);
    let flag_refs: Vec<&str> = flags.iter().map(String::as_str).collect();
    LicenceDetection {
        restriction_flags: restriction_flags_for(&flag_refs),
        id,
        spdx,
        flags,
        decided_by,
        conflict,
        evidence,
        notes,
    }
}

/// Opens a fixed-name child of `dir` as a regular, non-link file under the cap.
///
/// Returns `None` when it does not exist, is a link or not a regular file, or
/// is larger than [`MAX_TEXT_BYTES`] (a note is pushed in that case).
fn open_small_child(dir: &Path, name: &str, notes: &mut Vec<String>) -> Option<(String, Vec<u8>)> {
    let path = dir.join(name);
    // SECURITY (CWE-59): refuse links before opening.
    let meta = fs::symlink_metadata(&path).ok()?;
    if !meta.file_type().is_file() {
        if meta.file_type().is_symlink() {
            notes.push(format!("{name}: symbolic link skipped"));
        }
        return None;
    }
    if meta.len() > MAX_TEXT_BYTES {
        notes.push(format!(
            "{name}: larger than {MAX_TEXT_BYTES} bytes, skipped"
        ));
        return None;
    }
    let mut f = File::open(&path).ok()?;
    // SECURITY (CWE-367): re-check the opened handle's type and size.
    let m2 = f.metadata().ok()?;
    if !m2.is_file() || m2.len() > MAX_TEXT_BYTES {
        return None;
    }
    let mut buf = Vec::with_capacity(m2.len() as usize);
    (&mut f).take(MAX_TEXT_BYTES).read_to_end(&mut buf).ok()?;
    Some((name.to_string(), buf))
}

/// Lists the fixed-name licence files present in `dir` (case-insensitive),
/// returning their real names. Bounded by the directory entry cap.
fn licence_file_names(dir: &Path, limit: usize) -> Vec<String> {
    let Ok(rd) = fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in rd.take(limit).flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if LICENCE_FILE_NAMES.contains(&name.to_ascii_lowercase().as_str()) {
            out.push(name);
        }
    }
    out.sort();
    out
}

/// Finds the README name in `dir` (README.md, any case).
fn readme_name(dir: &Path, limit: usize) -> Option<String> {
    let rd = fs::read_dir(dir).ok()?;
    rd.take(limit)
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .find(|n| n.eq_ignore_ascii_case("readme.md"))
}

/// Extracts the licence from a README's YAML front matter (line-based, no YAML
/// library, CWE-502).
///
/// Returns the first value of `license:` (scalar or list). Hugging Face cards
/// that use a custom licence write `license: other` plus `license_name: qwen`
/// (or `deepseek`, `mrl`, `stabilityai-ai-community`, ...); in that case the
/// `license_name` value is returned instead, so the registry can resolve it
/// (LIC-11). An unrecognised `license_name` still resolves to `unknown`.
pub fn front_matter_licence(text: &str) -> Option<String> {
    let licence = front_matter_key(text, &["license", "licence"])?;
    if licence.eq_ignore_ascii_case("other") {
        if let Some(name) = front_matter_key(text, &["license_name", "licence_name"]) {
            if !name.is_empty() {
                return Some(name);
            }
        }
    }
    Some(licence)
}

/// Returns the first value of one of `keys` in the YAML front matter
/// (top-level keys only, at most 2 000 lines read, CWE-400).
fn front_matter_key(text: &str, keys: &[&str]) -> Option<String> {
    let mut lines = text.lines();
    if lines.next().map(str::trim) != Some("---") {
        return None;
    }
    let mut pending_list = false;
    for line in lines.take(2_000) {
        if line.trim() == "---" {
            break;
        }
        if pending_list {
            let t = line.trim();
            if let Some(v) = t.strip_prefix("- ") {
                return Some(v.trim().trim_matches(|c| c == '"' || c == '\'').to_string());
            }
            if !t.is_empty() {
                pending_list = false;
            }
            continue;
        }
        if line.starts_with(char::is_whitespace) {
            continue;
        }
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        let key = k.trim();
        if !keys.contains(&key) {
            continue;
        }
        let v = v.trim();
        if v.is_empty() {
            pending_list = true;
            continue;
        }
        if let Some(inner) = v.strip_prefix('[') {
            let inner = inner.trim_end_matches(']');
            return inner
                .split(',')
                .next()
                .map(|s| s.trim().trim_matches(|c| c == '"' || c == '\'').to_string());
        }
        return Some(v.trim_matches(|c| c == '"' || c == '\'').to_string());
    }
    None
}

/// File name of the record `scripts/real/fetch_models.py` writes beside the files it has checked.
pub const FETCH_RECORD: &str = ".verified.json";

/// The licence named by a fetch record: its top-level `licence` text, or `None`.
///
/// The fetcher leaves out READMEs, so for many picture and sound models this is the only statement in the folder.
fn fetch_record_licence(bytes: &[u8]) -> Option<String> {
    let v: serde_json::Value = serde_json::from_slice(bytes).ok()?;
    Some(v.get("licence")?.as_str()?.to_string())
}

/// Collects folder-level evidence: model card front matter, licence files and the fetch record.
///
/// # Security
/// The fetch record is a file like any other in the folder: it proves nothing, it only declares. It therefore counts
/// as the weakest source, and one that disagrees with another gives `unknown` (CWE-345, CWE-20).
fn folder_evidence(
    vocab: &Vocabulary,
    dir: &Path,
    limits: &Limits,
    ev: &mut Vec<LicenceEvidence>,
    notes: &mut Vec<String>,
) {
    if let Some(readme) = readme_name(dir, limits.max_entries_per_dir) {
        if let Some((name, bytes)) = open_small_child(dir, &readme, notes) {
            let text = String::from_utf8_lossy(&bytes);
            if let Some(declared) = front_matter_licence(&text) {
                ev.push(LicenceEvidence {
                    source: LicenceSource::ModelCard,
                    file: name,
                    id: resolve_declared(vocab, &declared),
                    declared: evidence_text(&declared),
                });
            }
        }
    }
    for name in licence_file_names(dir, limits.max_entries_per_dir) {
        if let Some((name, bytes)) = open_small_child(dir, &name, notes) {
            let text = String::from_utf8_lossy(&bytes);
            let id = identify_licence_text(&text).unwrap_or("unknown");
            ev.push(LicenceEvidence {
                source: LicenceSource::LicenceFile,
                file: name,
                declared: if id == "unknown" {
                    "unrecognised licence text".to_string()
                } else {
                    format!("text matches {id}")
                },
                id: id.to_string(),
            });
        }
    }
    if let Some((name, bytes)) = open_small_child(dir, FETCH_RECORD, notes) {
        if let Some(declared) = fetch_record_licence(&bytes) {
            ev.push(LicenceEvidence {
                source: LicenceSource::FetchRecord,
                file: name,
                id: resolve_declared(vocab, &declared),
                declared: evidence_text(&declared),
            });
        }
    }
}

/// Reads the declared licence in one weight file header, by extension.
///
/// GGUF, safetensors and ONNX headers are read with this crate's bounded
/// readers; no tensor data is read. Pickle checkpoints are never opened.
fn header_evidence(
    vocab: &Vocabulary,
    file: &Path,
    limits: &Limits,
    notes: &mut Vec<String>,
) -> Option<LicenceEvidence> {
    let ext = file
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase)
        .unwrap_or_default();
    let name = file
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    // SECURITY (CWE-59): only regular files, never links.
    let meta = fs::symlink_metadata(file).ok()?;
    if !meta.file_type().is_file() {
        notes.push(format!("{name}: not a regular file"));
        return None;
    }
    let declared: Option<String> = match ext.as_str() {
        "gguf" => {
            let mut f = File::open(file).ok()?;
            let len = f.metadata().ok()?.len();
            crate::gguf::read_gguf_header(&mut f, len, limits)
                .ok()
                .and_then(|h| h.declared.license)
        }
        "safetensors" => {
            let mut f = File::open(file).ok()?;
            let len = f.metadata().ok()?.len();
            crate::safetensors::read_safetensors_header(&mut f, len, limits)
                .ok()
                .and_then(|h| h.declared.license)
        }
        "onnx" => {
            let mut f = File::open(file).ok()?;
            let len = f.metadata().ok()?.len();
            read_onnx_licence(&mut f, len, limits)
        }
        "bin" | "pt" | "pth" | "ckpt" | "pkl" => {
            notes.push(format!(
                "{name}: pickle checkpoint never opened (UNX-SR-01); licence comes from the folder"
            ));
            None
        }
        _ => None,
    };
    declared.map(|d| LicenceEvidence {
        source: LicenceSource::WeightHeader,
        file: name,
        id: resolve_declared(vocab, &d),
        declared: evidence_text(&d),
    })
}

/// ONNX `metadata_props` `license` / `licence` / `license_name`.
fn read_onnx_licence<R: Read + Seek>(r: &mut R, len: u64, limits: &Limits) -> Option<String> {
    let h = crate::onnx::read_onnx_reader(r, len, limits).ok()?;
    ["license", "licence", "license_name", "spdx_license"]
        .iter()
        .find_map(|k| h.metadata_props.get(*k).cloned())
}

/// Detects the licence of a model file or model folder.
///
/// * A folder: its model card, licence files and every weight-file header at
///   the top level (bounded by `limits.max_entries_per_dir`).
/// * A file: its header plus the folder evidence of its parent folder.
///
/// `.nxm` files are resolved by nexus-ollama (it owns the composite parser);
/// callers there pass the component record through [`resolve_evidence`] with
/// [`LicenceSource::NxmComponent`]. Here a `.nxm` path only contributes its
/// folder evidence and a note.
pub fn detect_model_licence(vocab: &Vocabulary, path: &Path, limits: &Limits) -> LicenceDetection {
    let mut ev = Vec::new();
    let mut notes = Vec::new();
    let meta = fs::symlink_metadata(path);
    match meta {
        Ok(m) if m.is_dir() => {
            folder_evidence(vocab, path, limits, &mut ev, &mut notes);
            if let Ok(rd) = fs::read_dir(path) {
                for entry in rd.take(limits.max_entries_per_dir).flatten() {
                    if ev.len() >= MAX_EVIDENCE {
                        break;
                    }
                    let p = entry.path();
                    if let Some(e) = header_evidence(vocab, &p, limits, &mut notes) {
                        ev.push(e);
                    }
                }
            }
        }
        Ok(m) if m.is_file() => {
            if path
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("nxm"))
            {
                notes.push(
                    ".nxm: component licence records are read by nexus-ollama (runtime_license_manifest)"
                        .to_string(),
                );
            }
            if let Some(e) = header_evidence(vocab, path, limits, &mut notes) {
                ev.push(e);
            }
            if let Some(parent) = path.parent() {
                folder_evidence(vocab, parent, limits, &mut ev, &mut notes);
            }
        }
        Ok(_) => notes.push("not a regular file or folder (links are not followed)".to_string()),
        Err(_) => notes.push("path not readable".to_string()),
    }
    let mut d = resolve_evidence(vocab, ev);
    notes.append(&mut d.notes);
    d.notes = notes;
    d
}

/// Evidence from an Ollama licence layer text (the `application/vnd.ollama.image.license`
/// layer, already read and bounded by `ollama_store`).
pub fn ollama_layer_evidence(text: &str) -> LicenceEvidence {
    let id = identify_licence_text(text).unwrap_or("unknown");
    LicenceEvidence {
        source: LicenceSource::OllamaLayer,
        file: "license layer".to_string(),
        declared: if id == "unknown" {
            "unrecognised licence text".to_string()
        } else {
            format!("text matches {id}")
        },
        id: id.to_string(),
    }
}

/// Reads the `license` field of a JSON package manifest (package.json).
fn package_json_licence(text: &str) -> Option<String> {
    let v: serde_json::Value = serde_json::from_str(text).ok()?;
    match v.get("license")? {
        serde_json::Value::String(s) => Some(s.clone()),
        serde_json::Value::Object(o) => o.get("type")?.as_str().map(str::to_string),
        _ => None,
    }
}

/// Reads `license = "..."` from a TOML manifest's `[package]` / `[project]`
/// table, line-based (no TOML parser, bounded): Cargo.toml and pyproject.toml.
/// `license = { text = "..." }` (PEP 621) is read too.
fn toml_licence(text: &str) -> Option<String> {
    let mut in_table = false;
    for line in text.lines().take(5_000) {
        let t = line.trim();
        if t.starts_with('[') {
            in_table = matches!(t, "[package]" | "[project]" | "[tool.poetry]");
            continue;
        }
        if !in_table {
            continue;
        }
        let Some((k, v)) = t.split_once('=') else {
            continue;
        };
        if k.trim() != "license" {
            continue;
        }
        let v = v.trim();
        if let Some(inner) = v.strip_prefix('{') {
            // { text = "MIT" } or { file = "LICENSE" } (file is read separately)
            let inner = inner.trim_end_matches('}');
            for part in inner.split(',') {
                if let Some((pk, pv)) = part.split_once('=') {
                    if pk.trim() == "text" {
                        return Some(pv.trim().trim_matches('"').trim_matches('\'').to_string());
                    }
                }
            }
            return None;
        }
        return Some(v.trim_matches('"').trim_matches('\'').to_string());
    }
    None
}

/// Detects the licence of a user's *project* (not a model).
///
/// Evidence: package.json / Cargo.toml / pyproject.toml `license`, then the
/// project's licence files. P2P-AI uses the result only to pre-tick the
/// accepted-licence checkboxes; the user confirms them, and with an `unknown`
/// project licence nothing is pre-ticked (fail closed).
pub fn detect_project_licence(vocab: &Vocabulary, dir: &Path, limits: &Limits) -> LicenceDetection {
    let mut ev = Vec::new();
    let mut notes = Vec::new();
    for (file, reader) in [
        (
            "package.json",
            package_json_licence as fn(&str) -> Option<String>,
        ),
        ("Cargo.toml", toml_licence),
        ("pyproject.toml", toml_licence),
    ] {
        if let Some((name, bytes)) = open_small_child(dir, file, &mut notes) {
            if let Some(d) = reader(&String::from_utf8_lossy(&bytes)) {
                ev.push(LicenceEvidence {
                    source: LicenceSource::PackageManifest,
                    file: name,
                    id: resolve_declared(vocab, &d),
                    declared: evidence_text(&d),
                });
            }
        }
    }
    for name in licence_file_names(dir, limits.max_entries_per_dir) {
        if let Some((name, bytes)) = open_small_child(dir, &name, &mut notes) {
            let id = identify_licence_text(&String::from_utf8_lossy(&bytes)).unwrap_or("unknown");
            ev.push(LicenceEvidence {
                source: LicenceSource::LicenceFile,
                file: name,
                declared: if id == "unknown" {
                    "unrecognised licence text".to_string()
                } else {
                    format!("text matches {id}")
                },
                id: id.to_string(),
            });
        }
    }
    let mut d = resolve_evidence(vocab, ev);
    notes.append(&mut d.notes);
    d.notes = notes;
    d
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn vocab() -> &'static Vocabulary {
        Vocabulary::builtin()
    }

    fn tmpdir(tag: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!(
            "nexus-licdet-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        fs::create_dir_all(&d).unwrap();
        d
    }

    fn write(dir: &Path, name: &str, body: &str) {
        let mut f = File::create(dir.join(name)).unwrap();
        f.write_all(body.as_bytes()).unwrap();
    }

    const APACHE: &str =
        "Apache License\n Version 2.0, January 2004\n http://www.apache.org/licenses/";
    const MIT: &str = "MIT License\n\nPermission is hereby granted, free of charge, to any person";

    #[test]
    fn registry_spdx_table_matches_json() {
        let v: serde_json::Value = serde_json::from_str(crate::record::LICENSES_JSON).unwrap();
        let arr = v["licenses"].as_array().unwrap();
        assert_eq!(
            arr.len(),
            SPDX_TABLE.len(),
            "SPDX_TABLE drifted from the registry"
        );
        for e in arr {
            let id = e["id"].as_str().unwrap();
            let spdx = e["spdx"].as_str().unwrap();
            assert!(SPDX_TABLE.contains(&(id, spdx)), "missing {id}/{spdx}");
        }
    }

    #[test]
    fn every_registry_licence_has_a_text_fingerprint_or_is_unknown() {
        for (id, _) in SPDX_TABLE {
            if *id == "unknown" {
                continue;
            }
            assert!(
                TEXT_FINGERPRINTS.iter().any(|(f, _)| f == id),
                "no fingerprint for {id}"
            );
        }
    }

    #[test]
    fn text_identification_is_specific_and_fails_closed() {
        assert_eq!(identify_licence_text(APACHE), Some("apache-2.0"));
        assert_eq!(identify_licence_text(MIT), Some("mit"));
        assert_eq!(
            identify_licence_text(
                "GNU AFFERO GENERAL PUBLIC LICENSE Version 3 ... GNU General Public License"
            ),
            Some("agpl-3.0")
        );
        assert_eq!(
            identify_licence_text("GNU LESSER GENERAL PUBLIC LICENSE\n Version 3, 29 June 2007"),
            Some("lgpl-3.0")
        );
        assert_eq!(
            identify_licence_text("Attribution-NonCommercial-ShareAlike 4.0 International"),
            Some("cc-by-nc-sa-4.0")
        );
        assert_eq!(
            identify_licence_text("Creative Commons Attribution 4.0 International"),
            Some("cc-by-4.0")
        );
        // GPL v2 is not in the registry: no guess.
        assert_eq!(
            identify_licence_text("GNU General Public License version 2"),
            None
        );
        // Two unrelated texts in one file: no guess (CWE-20).
        assert_eq!(identify_licence_text(&format!("{APACHE}\n{MIT}")), None);
        assert_eq!(identify_licence_text("all rights reserved"), None);
        // Line wrapping does not matter.
        assert_eq!(
            identify_licence_text("Permission is hereby\n   granted, free of\tcharge"),
            Some("mit")
        );
    }

    #[test]
    fn declared_strings_go_through_the_registry() {
        let v = vocab();
        assert_eq!(resolve_declared(v, "Apache-2.0"), "apache-2.0");
        assert_eq!(resolve_declared(v, "apache-2.0"), "apache-2.0");
        assert_eq!(resolve_declared(v, "MIT OR mit"), "mit");
        assert_eq!(resolve_declared(v, "MIT OR Apache-2.0"), "unknown");
        assert_eq!(resolve_declared(v, "other"), "unknown");
        assert_eq!(resolve_declared(v, ""), "unknown");
        assert_eq!(
            resolve_declared(v, "totally-permissive-trust-me"),
            "unknown"
        );
        assert_eq!(resolve_declared(v, &"a".repeat(10_000)), "unknown");
    }

    #[test]
    fn front_matter_scalar_flow_and_block_lists() {
        assert_eq!(
            front_matter_licence("---\nlicense: apache-2.0\ntags: [x]\n---\n# card"),
            Some("apache-2.0".into())
        );
        assert_eq!(
            front_matter_licence("---\nlicense: [\"mit\", \"apache-2.0\"]\n---"),
            Some("mit".into())
        );
        assert_eq!(
            front_matter_licence("---\nlicense:\n  - gemma\n---"),
            Some("gemma".into())
        );
        assert_eq!(
            front_matter_licence("# no front matter\nlicense: mit"),
            None
        );
        // A nested key named license is not top-level.
        assert_eq!(
            front_matter_licence("---\nmodel:\n  license: mit\n---"),
            None
        );
    }

    #[test]
    fn folder_with_card_and_licence_file_agreeing() {
        let d = tmpdir("agree");
        write(&d, "README.md", "---\nlicense: apache-2.0\n---\n");
        write(&d, "LICENSE", APACHE);
        write(&d, "pytorch_model.bin", "not opened");
        let r = detect_model_licence(vocab(), &d, &Limits::default());
        assert_eq!(r.id, "apache-2.0");
        assert_eq!(r.spdx, "Apache-2.0");
        assert_eq!(r.decided_by, Some(LicenceSource::ModelCard));
        assert!(!r.conflict);
        assert!(r
            .notes
            .iter()
            .any(|n| n.contains("pickle checkpoint never opened")));
        // No full path in the evidence (CWE-200).
        let dir_str = d.to_string_lossy().to_string();
        assert!(r.evidence.iter().all(|e| !e.file.contains(&dir_str)));
        fs::remove_dir_all(&d).ok();
    }

    #[test]
    fn folder_with_disagreeing_sources_is_a_conflict() {
        let d = tmpdir("conflict");
        write(&d, "README.md", "---\nlicense: mit\n---\n");
        write(&d, "LICENSE", "Attribution-NonCommercial 4.0 International");
        let r = detect_model_licence(vocab(), &d, &Limits::default());
        assert_eq!(r.id, "unknown");
        assert!(r.conflict);
        assert!(r.flags.contains(&"unknown".to_string()));
        fs::remove_dir_all(&d).ok();
    }

    #[test]
    fn empty_folder_is_unknown_not_permissive() {
        let d = tmpdir("empty");
        let r = detect_model_licence(vocab(), &d, &Limits::default());
        assert_eq!(r.id, "unknown");
        assert!(!r.conflict);
        assert_eq!(r.restriction_flags, vec!["unknown".to_string()]);
        fs::remove_dir_all(&d).ok();
    }

    #[test]
    fn oversized_licence_file_is_skipped() {
        let d = tmpdir("big");
        write(
            &d,
            "LICENSE",
            &format!("{MIT}{}", " ".repeat(MAX_TEXT_BYTES as usize + 10)),
        );
        let r = detect_model_licence(vocab(), &d, &Limits::default());
        assert_eq!(r.id, "unknown");
        assert!(r.notes.iter().any(|n| n.contains("larger than")));
        fs::remove_dir_all(&d).ok();
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_licence_file_is_not_followed() {
        let d = tmpdir("link");
        let outside = tmpdir("outside");
        write(&outside, "secret", MIT);
        std::os::unix::fs::symlink(outside.join("secret"), d.join("LICENSE")).unwrap();
        let r = detect_model_licence(vocab(), &d, &Limits::default());
        assert_eq!(r.id, "unknown");
        assert!(r.notes.iter().any(|n| n.contains("symbolic link")));
        fs::remove_dir_all(&d).ok();
        fs::remove_dir_all(&outside).ok();
    }

    #[test]
    fn nxm_record_decides_over_weaker_sources() {
        let ev = vec![
            LicenceEvidence {
                source: LicenceSource::LicenceFile,
                file: "LICENSE".into(),
                declared: "text matches mit".into(),
                id: "mit".into(),
            },
            LicenceEvidence {
                source: LicenceSource::NxmComponent,
                file: "model.nxm".into(),
                declared: "CC-BY-NC-4.0".into(),
                id: "cc-by-nc-4.0".into(),
            },
        ];
        let r = resolve_evidence(vocab(), ev);
        assert_eq!(r.id, "cc-by-nc-4.0");
        assert_eq!(r.decided_by, Some(LicenceSource::NxmComponent));
        assert!(r.restriction_flags.contains(&"non-commercial".to_string()));
        assert!(r.notes.iter().any(|n| n.contains("record decides")));
    }

    #[test]
    fn evidence_list_is_capped() {
        let ev: Vec<_> = (0..100)
            .map(|_| LicenceEvidence {
                source: LicenceSource::LicenceFile,
                file: "LICENSE".into(),
                declared: "x".into(),
                id: "mit".into(),
            })
            .collect();
        let r = resolve_evidence(vocab(), ev);
        assert_eq!(r.evidence.len(), MAX_EVIDENCE);
        assert_eq!(r.id, "mit");
    }

    #[test]
    fn project_manifests_and_licence_files() {
        let d = tmpdir("proj");
        write(&d, "package.json", r#"{"name":"x","license":"MIT"}"#);
        write(&d, "LICENSE", MIT);
        let r = detect_project_licence(vocab(), &d, &Limits::default());
        assert_eq!(r.id, "mit");
        fs::remove_dir_all(&d).ok();

        let d = tmpdir("proj2");
        write(
            &d,
            "Cargo.toml",
            "[package]\nname = \"x\"\nlicense = \"Apache-2.0\"\n",
        );
        let r = detect_project_licence(vocab(), &d, &Limits::default());
        assert_eq!(r.id, "apache-2.0");
        assert_eq!(r.decided_by, Some(LicenceSource::PackageManifest));
        fs::remove_dir_all(&d).ok();

        let d = tmpdir("proj3");
        write(
            &d,
            "pyproject.toml",
            "[project]\nname='x'\nlicense = { text = \"GPL-3.0-or-later\" }\n",
        );
        let r = detect_project_licence(vocab(), &d, &Limits::default());
        assert_eq!(r.id, "gpl-3.0");
        fs::remove_dir_all(&d).ok();

        // Dual-licensed project expression stays unknown here (no single id).
        let d = tmpdir("proj4");
        write(
            &d,
            "Cargo.toml",
            "[package]\nlicense = \"MIT OR Apache-2.0\"\n",
        );
        let r = detect_project_licence(vocab(), &d, &Limits::default());
        assert_eq!(r.id, "unknown");
        assert_eq!(r.evidence[0].declared, "MIT OR Apache-2.0");
        fs::remove_dir_all(&d).ok();
    }

    fn write_safetensors(dir: &Path, name: &str, licence: &str) {
        let header = format!(
            r#"{{"__metadata__":{{"modelspec.license":"{licence}"}},"w":{{"dtype":"F32","shape":[1],"data_offsets":[0,4]}}}}"#
        );
        let mut bytes = (header.len() as u64).to_le_bytes().to_vec();
        bytes.extend_from_slice(header.as_bytes());
        bytes.extend_from_slice(&[0u8; 4]);
        fs::write(dir.join(name), bytes).unwrap();
    }

    #[test]
    fn safetensors_header_licence_and_folder_agreement() {
        let d = tmpdir("st");
        write_safetensors(&d, "model.safetensors", "CC-BY-NC-4.0");
        let r = detect_model_licence(vocab(), &d.join("model.safetensors"), &Limits::default());
        assert_eq!(r.id, "cc-by-nc-4.0");
        assert_eq!(r.decided_by, Some(LicenceSource::WeightHeader));
        // Header says NC, the folder's card says MIT: conflict, fail closed.
        write(&d, "README.md", "---\nlicense: mit\n---\n");
        let r = detect_model_licence(vocab(), &d, &Limits::default());
        assert_eq!(r.id, "unknown");
        assert!(r.conflict);
        fs::remove_dir_all(&d).ok();
    }

    #[test]
    fn ollama_layer_text() {
        assert_eq!(
            ollama_layer_evidence("LLAMA 3.2 COMMUNITY LICENSE AGREEMENT").id,
            "llama3.2"
        );
        assert_eq!(ollama_layer_evidence("custom terms").id, "unknown");
    }

    /// LIC-11: the opening lines of each newly registered licence (as
    /// published, 2026-12-05) identify exactly one id, and the Llama
    /// versions and the two Qwen agreements do not shadow each other.
    #[test]
    fn lic11_new_licence_headers() {
        let cases = [
            (
                "LLAMA 3.1 COMMUNITY LICENSE AGREEMENT\nLlama 3.1 Version",
                "llama3.1",
            ),
            (
                "**LLAMA 3.3 COMMUNITY LICENSE AGREEMENT**\nLlama 3.3",
                "llama3.3",
            ),
            (
                "LLAMA 4 COMMUNITY LICENSE AGREEMENT\nLlama 4 Version",
                "llama4",
            ),
            (
                "Qwen LICENSE AGREEMENT\nRelease Date: September 19, 2024",
                "qwen",
            ),
            (
                "Qwen RESEARCH LICENSE AGREEMENT\nRelease Date",
                "qwen-research",
            ),
            (
                "STABILITY AI COMMUNITY LICENSE AGREEMENT\nLast Updated",
                "stabilityai-ai-community",
            ),
            (
                "DEEPSEEK LICENSE AGREEMENT\nVersion 1.0, 23 October 2023",
                "deepseek",
            ),
            ("# Mistral AI Research License\nIf You want to use", "mrl"),
            (
                "# Mistral AI Non-Production License\nThis license allows",
                "mnpl-0.1",
            ),
        ];
        for (text, id) in cases {
            assert_eq!(identify_licence_text(text), Some(id), "{text}");
            // The registry knows the id and gives it an SPDX LicenseRef.
            assert!(vocab().licenses.contains_key(id), "{id} not in registry");
            assert!(registry_spdx(id).unwrap().starts_with("LicenseRef-"));
        }
    }

    /// LTX-E26: the two LTX model licences are recognised by their titles, and the second one is not taken for the
    /// Apache licence of the code that it names.
    #[test]
    fn ltx_e26_the_ltx_licences_are_recognised() {
        assert_eq!(
            identify_licence_text(
                "LTX-2 Community License Agreement\nLicense date: January 5, 2026"
            ),
            Some("ltx-2-community")
        );
        assert_eq!(
            identify_licence_text(
                "LTX-2.x Community License Agreement\nThe code is under the Apache License, Version 2.0."
            ),
            Some("ltx-2x-community")
        );
        for id in ["ltx-2-community", "ltx-2x-community"] {
            let (_, flags) = registry_entry(vocab(), id);
            for f in ["use-restrictions", "distill-derivative", "share-alike"] {
                assert!(flags.iter().any(|x| x == f), "{id} {f}");
            }
            for f in ["permissive", "commercial-allowed"] {
                assert!(!flags.iter().any(|x| x == f), "{id} {f}");
            }
            assert!(vocab().licence_notice(id).unwrap().contains("10,000,000"));
        }
        // The names used on model cards.
        let card = "---\nlicense: other\nlicense_name: ltx-2-community-license-agreement\n---\n";
        assert_eq!(
            resolve_declared(vocab(), &front_matter_licence(card).unwrap()),
            "ltx-2-community"
        );
        assert_eq!(
            resolve_declared(vocab(), "stabilityai-community"),
            "stabilityai-ai-community"
        );
        assert!(vocab().licence_notice("mit").is_none());
    }

    /// CWE-863: a plain licence with limits of its own is not the plain licence.
    #[test]
    fn a_plain_licence_with_added_limits_is_unknown() {
        assert_eq!(identify_licence_text(MIT), Some("mit"));
        assert_eq!(identify_licence_text(APACHE), Some("apache-2.0"));
        for limit in LIMIT_PHRASES {
            for plain in [MIT, APACHE] {
                let text = format!("{plain}\nHowever: {limit}.").to_uppercase();
                assert_eq!(identify_licence_text(&text), None, "{limit}");
            }
        }
        // A licence that has its own entry keeps it: limits are what it is made of.
        assert_eq!(
            identify_licence_text(
                "LLAMA 3.1 COMMUNITY LICENSE AGREEMENT\n700 million monthly active users"
            ),
            Some("llama3.1")
        );
    }

    /// LTX-E34: a folder without a card gets its licence from the fetcher's record; a record never overrules.
    #[test]
    fn the_fetch_record_is_the_weakest_evidence() {
        let d = tmpdir("fetched");
        write(
            &d,
            FETCH_RECORD,
            r#"{"id":"sd-turbo","licence":"stabilityai-community","files":[]}"#,
        );
        let r = detect_model_licence(vocab(), &d, &Limits::default());
        assert_eq!(r.id, "stabilityai-ai-community");
        assert_eq!(r.decided_by, Some(LicenceSource::FetchRecord));
        assert_eq!(r.decided_by.unwrap().label(), "fetch_record");
        // SECURITY: disagreeing sources give no answer.
        write(&d, "README.md", "---\nlicense: mit\n---\n");
        let r = detect_model_licence(vocab(), &d, &Limits::default());
        assert_eq!((r.id.as_str(), r.conflict), ("unknown", true));
        // A broken record, or one with an id nobody registered, says nothing.
        for body in ["{", "[]", r#"{"licence":5}"#, r#"{"licence":"lfm1.0"}"#] {
            write(&d, FETCH_RECORD, body);
            let r = detect_model_licence(vocab(), &d, &Limits::default());
            assert_eq!((r.id.as_str(), r.conflict), ("mit", false), "{body}");
        }
        fs::remove_dir_all(&d).ok();
    }

    /// LIC-11: `license: other` + `license_name: <id>` resolves through
    /// `license_name`; an unknown name stays unknown (fail closed).
    #[test]
    fn front_matter_license_name_for_other() {
        let card = "---\nlicense: other\nlicense_name: qwen-research\nlicense_link: x\n---\n";
        assert_eq!(front_matter_licence(card).as_deref(), Some("qwen-research"));
        assert_eq!(resolve_declared(vocab(), "qwen-research"), "qwen-research");
        let card = "---\nlicense: other\nlicense_name: made-up-terms\n---\n";
        assert_eq!(
            resolve_declared(vocab(), &front_matter_licence(card).unwrap()),
            "unknown"
        );
        let card = "---\nlicense: other\n---\n";
        assert_eq!(front_matter_licence(card).as_deref(), Some("other"));
        // A normal licence ignores license_name.
        let card = "---\nlicense: mit\nlicense_name: qwen\n---\n";
        assert_eq!(front_matter_licence(card).as_deref(), Some("mit"));
    }
}
