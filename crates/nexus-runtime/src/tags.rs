//! # Tag Records for the runtime's model routes (UNX-API-01)
//!
//! **Purpose.** Connects the read-only detection crate `nexus-detect` to the HTTP
//! routes of `nexus-runtime`. It builds a Tag Record (page 03 of the universal
//! `.nxm` plan) for one file in the runtime's models folder, keeps a small
//! in-memory cache of finished records, and builds the bodies of the
//! taxonomy route and the explain route.
//!
//! **Inputs.** A path relative to the models folder, supplied by a local HTTP
//! client. This is untrusted input.
//! **Outputs.** JSON values that are added to responses. Existing fields of
//! those responses are never changed (BR-04, PAR-A2).
//!
//! **Trust boundary.** Everything in the model file is untrusted. Every byte is
//! read through `nexus-detect`, which opens files only inside an approved root
//! and parses headers with byte budgets.
//!
//! **Security controls.**
//! - CWE-22, CWE-59, CWE-367: a request names a file by a relative path.
//!   [`validate_relative`] allow-lists that path, and then
//!   `ApprovedRoot::open` resolves links and refuses anything that leaves the
//!   models folder.
//! - CWE-400: header reads use the `nexus-detect` limits. The cache holds at
//!   most [`MAX_CACHE_ENTRIES`] records, and a full cache is cleared rather
//!   than allowed to grow.
//! - CWE-200, CWE-532 (UNX-SR-10/11): records hold only display-safe text.
//!   Errors returned to a client are fixed messages, and never contain a path
//!   or an OS error string.
//! - UNX-SR-01: no code from a model file is run. Formats that can carry code
//!   (S2) are only sniffed, never parsed.
//! - NIST SI-10 (input validation) and AC-6 (least privilege): the routes are
//!   read-only.
//!
//! **Dependencies.** `nexus-detect`, a workspace crate. It adds no new
//! third-party crate.

use std::collections::HashMap;
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use nexus_detect::acquire::{ApprovedRoot, Limits};
use nexus_detect::compat::{
    check_capabilities, summarise_by_task, CapabilityPack, CapabilityResult,
};
use nexus_detect::fingerprint::{to_part, FingerprintHit};
use nexus_detect::gguf::{read_gguf_header, read_gguf_tensors};
use nexus_detect::record::{
    build_record, content_digest, facts_from_gguf, facts_from_safetensors, DroppedTag, Integrity,
    Provenance, RecordInput, SubjectKind, TagRecord, Vocabulary, NX_TAXONOMY_VERSION,
};
use nexus_detect::registry::FormatRegistry;
use nexus_detect::rules::Facts;
use nexus_detect::safetensors::read_safetensors_header;
use nexus_detect::sniff::{sniff_file, SniffReport};
use nexus_detect::tagger::tag;
use serde::Serialize;

/// Most records kept in memory. When the cache is full it is cleared, so it
/// cannot grow without bound (CWE-400).
pub const MAX_CACHE_ENTRIES: usize = 1024;

/// Longest relative path the explain route accepts, in bytes.
pub const MAX_RELATIVE_PATH: usize = 512;

/// Why a record could not be built. Each variant maps to a fixed message, so
/// no path or OS detail reaches a client (CWE-209).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TagError {
    /// The path failed the allow-list.
    BadPath,
    /// The file is missing, outside the models folder, or not a regular file.
    NotFound,
    /// A header could not be parsed within the limits.
    Unreadable,
    /// The record did not validate. This would be a bug, not a property of the
    /// file.
    Internal,
}

impl TagError {
    /// Fixed, client-safe message.
    pub fn message(self) -> &'static str {
        match self {
            TagError::BadPath => "file must be a relative path inside the models folder",
            TagError::NotFound => "file not found in the models folder",
            TagError::Unreadable => "file headers could not be read within the limits",
            TagError::Internal => "tag record could not be built",
        }
    }
}

/// Everything detection found for one file. The explain route returns all of
/// it; the inspect route returns only `record`.
#[derive(Debug, Clone, Serialize)]
pub struct Explained {
    /// Path relative to the models folder, as it was asked for.
    pub file: String,
    /// Stage 1 result: format, safety class, findings.
    pub sniff: SniffReport,
    /// Structural fingerprints that matched.
    pub fingerprints: Vec<FingerprintHit>,
    /// The finished, validated record.
    pub record: TagRecord,
    /// Tags that were not stored, and why.
    pub dropped_tags: Vec<DroppedTag>,
    /// Capability verdict per task for this file on its own.
    pub capabilities: Vec<CapabilityResult>,
}

/// Small summary of a cached record for the list route.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct TagSummary {
    /// `ready` when a record is cached, `pending` when none has been built yet.
    pub status: &'static str,
    /// Task ids of the record.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub tasks: Vec<String>,
    /// `arch:<family>` of the record.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub arch: Option<String>,
    /// Effective safety class (`S0`, `S1` or `S2`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub safety_class: Option<String>,
}

impl TagSummary {
    fn pending() -> Self {
        Self {
            status: "pending",
            tasks: Vec::new(),
            arch: None,
            safety_class: None,
        }
    }
}

/// The key that decides whether a cached record is still current: size and
/// modification time of the file. A changed file gets a new record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Stamp {
    len: u64,
    mtime_ns: u128,
}

/// In-memory cache of finished records, keyed by relative path.
#[derive(Debug, Default)]
pub struct TagCache {
    inner: Mutex<HashMap<String, (Stamp, Arc<Explained>)>>,
}

impl TagCache {
    /// Empty cache.
    pub fn new() -> Self {
        Self::default()
    }

    fn get(&self, key: &str, stamp: Stamp) -> Option<Arc<Explained>> {
        let map = self.inner.lock().ok()?;
        map.get(key)
            .filter(|(s, _)| *s == stamp)
            .map(|(_, e)| Arc::clone(e))
    }

    fn put(&self, key: String, stamp: Stamp, value: Arc<Explained>) {
        if let Ok(mut map) = self.inner.lock() {
            // SECURITY: bounded cache; clearing is simple and cannot be gamed
            // into keeping stale entries (CWE-400).
            if map.len() >= MAX_CACHE_ENTRIES && !map.contains_key(&key) {
                map.clear();
            }
            map.insert(key, (stamp, value));
        }
    }

    /// Summary for the list route, from the cache only. It never reads the
    /// file's contents, so listing stays fast.
    pub fn summary(&self, models_dir: &Path, relative: &str) -> TagSummary {
        let Some(stamp) = stamp_of(&models_dir.join(relative)) else {
            return TagSummary::pending();
        };
        match self.get(relative, stamp) {
            Some(e) => TagSummary {
                status: "ready",
                tasks: e.record.tasks.iter().map(|t| t.id.clone()).collect(),
                arch: Some(e.record.architecture.arch.clone()),
                safety_class: Some(format!("{:?}", e.record.format.safety_class)),
            },
            None => TagSummary::pending(),
        }
    }
}

fn stamp_of(path: &Path) -> Option<Stamp> {
    let meta = std::fs::metadata(path).ok()?;
    let mtime_ns = meta
        .modified()
        .ok()?
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    Some(Stamp {
        len: meta.len(),
        mtime_ns,
    })
}

/// Allow-lists a relative path from a client.
///
/// Accepts 1..=[`MAX_RELATIVE_PATH`] bytes of normal path parts. Refuses NUL,
/// backslashes, absolute paths, `.` and `..` parts, and drive prefixes.
///
/// # Errors
/// [`TagError::BadPath`].
///
/// # Security
/// The first of two checks against path traversal (CWE-22). The second is
/// `ApprovedRoot::open`, which also resolves symbolic links (CWE-59).
pub fn validate_relative(raw: &str) -> Result<PathBuf, TagError> {
    // SECURITY: length and character allow-list before any path handling.
    if raw.is_empty()
        || raw.len() > MAX_RELATIVE_PATH
        || raw.contains('\0')
        || raw.contains('\\')
        || raw.chars().any(char::is_control)
    {
        return Err(TagError::BadPath);
    }
    let p = Path::new(raw);
    // SECURITY: only plain name components; no root, no `.`/`..`, no prefix.
    if !p.components().all(|c| matches!(c, Component::Normal(_))) {
        return Err(TagError::BadPath);
    }
    Ok(p.to_path_buf())
}

/// Builds (or returns from the cache) everything detection finds for
/// `relative` inside `models_dir`.
///
/// This is blocking work: it hashes the whole file once. Call it from
/// `tokio::task::spawn_blocking`.
///
/// # Errors
/// See [`TagError`].
///
/// # Security
/// Confined open, bounded header reads, display-safe output; see the module
/// header.
pub fn explain(
    cache: &TagCache,
    models_dir: &Path,
    relative: &str,
) -> Result<Arc<Explained>, TagError> {
    let rel = validate_relative(relative)?;
    // SECURITY: the models folder is the approved root; nothing outside it is read.
    let root = ApprovedRoot::new(models_dir).map_err(|_| TagError::NotFound)?;
    let limits = Limits::default();
    let mut file = root.open(&rel, &limits).map_err(|_| TagError::NotFound)?;
    // The stamp comes from the open handle, so it describes the bytes read below.
    let meta = file.file.metadata().map_err(|_| TagError::NotFound)?;
    let stamp = Stamp {
        len: meta.len(),
        mtime_ns: meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_nanos())
            .unwrap_or(0),
    };
    if let Some(hit) = cache.get(relative, stamp) {
        return Ok(hit);
    }

    let registry = FormatRegistry::builtin();
    let vocab = Vocabulary::builtin();
    let report = sniff_file(&mut file, registry, &limits).map_err(|_| TagError::Unreadable)?;
    let len = file.len;

    // Headers are parsed only for the two S0 tensor formats; every other format
    // keeps its sniff result only (UNX-SR-01: nothing that can carry code is parsed).
    let mut gguf = None;
    let mut st = None;
    let mut facts = Facts::default();
    match report.format.as_deref() {
        Some("gguf") => {
            let h =
                read_gguf_header(&mut file.file, len, &limits).map_err(|_| TagError::Unreadable)?;
            let t = read_gguf_tensors(&mut file.file, len, &h, &limits)
                .map_err(|_| TagError::Unreadable)?;
            facts = facts_from_gguf(&h, &t, Some("gguf"));
            gguf = Some(h);
        }
        Some(fmt @ ("safetensors" | "safetensors-nx")) => {
            let h = read_safetensors_header(&mut file.file, len, &limits)
                .map_err(|_| TagError::Unreadable)?;
            facts = facts_from_safetensors(&h, Some(fmt));
            st = Some(h);
        }
        _ => {}
    }

    // Fingerprints plus the built-in rule pack v1 (UNX-DET-05).
    let tagged = tag(&facts);
    let hits = tagged.fingerprints;
    let outcome = tagged.outcome;

    // SECURITY: the subject id is the SHA-256 of the whole file (FIPS 180-4).
    use std::io::{Seek, SeekFrom};
    file.file
        .seek(SeekFrom::Start(0))
        .map_err(|_| TagError::Unreadable)?;
    let subject_id = content_digest(&mut file.file).map_err(|_| TagError::Unreadable)?;

    // Display name: the file name only, never the folder (UNX-SR-11).
    let display = rel.file_name().and_then(|n| n.to_str()).map(str::to_string);
    let input = RecordInput {
        kind: SubjectKind::Component,
        subject_id: &subject_id,
        display_name: display.as_deref(),
        sniff: &report,
        gguf: gguf.as_ref(),
        safetensors: st.as_ref(),
        rules: Some(&outcome),
        integrity: Integrity::NotCovered,
        provenance: Provenance::Imported,
        total_bytes: Some(len),
        generated_at: SystemTime::now(),
    };
    let (record, dropped) = build_record(&input, vocab).map_err(|_| TagError::Internal)?;

    let part = to_part(display.as_deref().unwrap_or("file"), &hits);
    let capabilities = check_capabilities(&[part], CapabilityPack::builtin(), vocab)
        .map(|r| summarise_by_task(&r))
        .unwrap_or_default();

    let out = Arc::new(Explained {
        file: relative.to_string(),
        sniff: report,
        fingerprints: hits,
        record,
        dropped_tags: dropped,
        capabilities,
    });
    cache.put(relative.to_string(), stamp, Arc::clone(&out));
    Ok(out)
}

/// Body of `GET /v1/nexus/taxonomy`: the pinned vocabularies and the ids of
/// the capability rules, so a client can show and validate tags offline.
pub fn taxonomy() -> serde_json::Value {
    let rules: Vec<serde_json::Value> = CapabilityPack::builtin()
        .rule_ids()
        .into_iter()
        .map(|(id, task)| serde_json::json!({ "id": id, "task": task }))
        .collect();
    serde_json::json!({
        "nx_taxonomy_version": NX_TAXONOMY_VERSION,
        "lists": Vocabulary::builtin().lists(),
        "capability_rules": rules,
        "formats": FormatRegistry::builtin()
            .formats()
            .iter()
            .map(|f| serde_json::json!({ "id": f.id, "safety_class": f.safety_class }))
            .collect::<Vec<_>>(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relative_paths_are_allow_listed() {
        for bad in [
            "",
            "/etc/passwd",
            "../x",
            "a/../../x",
            "./a",
            "a\\b",
            "a\0b",
            "a\nb",
        ] {
            assert_eq!(validate_relative(bad), Err(TagError::BadPath), "{bad:?}");
        }
        let long = "a".repeat(MAX_RELATIVE_PATH + 1);
        assert_eq!(validate_relative(&long), Err(TagError::BadPath));
        assert!(validate_relative("sub/model.gguf").is_ok());
    }

    #[test]
    fn error_messages_carry_no_detail() {
        for e in [
            TagError::BadPath,
            TagError::NotFound,
            TagError::Unreadable,
            TagError::Internal,
        ] {
            assert!(!e.message().contains('/'));
        }
    }

    #[test]
    fn taxonomy_lists_are_non_empty() {
        let t = taxonomy();
        assert_eq!(t["nx_taxonomy_version"], NX_TAXONOMY_VERSION);
        assert!(!t["capability_rules"].as_array().unwrap().is_empty());
        assert!(!t["formats"].as_array().unwrap().is_empty());
    }
}
