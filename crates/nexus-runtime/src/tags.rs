//! # Tag Records for the runtime's model routes (`UNX-API-01`, `UNX-API-02`, `UNX-DET-13`, `UNX-DET-17`, `UNX-TAX-06`)
//!
//! **Purpose.** Connects the read-only detection crate `nexus-detect` to the HTTP
//! routes of `nexus-runtime`. It builds a Tag Record (page 03 of the universal
//! `.nxm` plan) for one file in the runtime's models folder, parses GGUF,
//! safetensors, and ONNX (+ Piper `.onnx.json`) headers within strict budgets,
//! computes header-derived hardware fit estimates (`DR-06`), extracts path-free
//! producer lineage (`UNX-DET-17`), derives truthful NEXUS and Ollama
//! capability lists (`UNX-TAX-06`, `UNX-API-02`), and manages the local
//! user-label overlay (`DR-03` `"You said"`, stored outside shared Tag Records).
//!
//! **Inputs.** A path relative to the models folder, supplied by a local HTTP
//! client. This is untrusted input.
//! **Outputs.** JSON values that are added to responses. Existing fields of
//! those responses are never changed (`BR-04`, `PAR-A2`).
//!
//! **Trust boundary.** Everything in the model file is untrusted. Every byte is
//! read through `nexus-detect`, which opens files only inside an approved root
//! and parses headers with byte budgets.
//!
//! **Security controls.**
//! - `CWE-22`, `CWE-59`, `CWE-367`: a request names a file by a relative path.
//!   [`validate_relative`] allow-lists that path, and then
//!   `ApprovedRoot::open` resolves links and refuses anything that leaves the
//!   models folder.
//! - `CWE-400`: header reads use the `nexus-detect` limits. The cache holds at
//!   most [`MAX_CACHE_ENTRIES`] records, and a full cache is cleared rather
//!   than allowed to grow.
//! - `CWE-200`, `CWE-532` (`UNX-SR-10`/`11`): records hold only display-safe text.
//!   Errors returned to a client are fixed messages, and never contain a path
//!   or an OS error string.
//! - `UNX-SR-01`: no code from a model file is run. Formats that can carry code
//!   (`S2`) are only sniffed, never parsed, and return structured refusal guidance.
//! - `UNX-SR-09`: User-supplied labels (`UserModelLabel`) live strictly in a
//!   machine-local overlay (`user_labels` map) and NEVER overwrite `Derived` tags.
//!
//! **Dependencies.** `nexus-detect`, `serde`, `serde_json`.

use std::collections::{BTreeMap, HashMap};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use nexus_detect::acquire::{ApprovedRoot, Limits};
use nexus_detect::compat::{
    check_capabilities, summarise_by_task, CapabilityPack, CapabilityResult,
};
use nexus_detect::fingerprint::{to_part, FingerprintHit};
use nexus_detect::gguf::{read_gguf_header, read_gguf_tensors};
use nexus_detect::grouping::{classify_store_layout, StoreClassification};
use nexus_detect::lineage_and_fit::{
    build_refusal_guidance, classify_gguf_kind, derive_legacy_nexus_capabilities,
    derive_ollama_capabilities, estimate_model_fit, evaluate_local_capability_status,
    extract_image_usage_hints, extract_producer_lineage, FitEstimate, ImageUsageHints,
    LocalCapabilityStatus, RefusalGuidance,
};
use nexus_detect::onnx::{
    derive_onnx_structural_outcome, facts_from_onnx, parse_piper_onnx_json, read_onnx_reader,
};
use nexus_detect::record::{
    build_record, content_digest, facts_from_gguf, facts_from_safetensors, looks_local,
    utc_timestamp, DroppedTag, Integrity, RecordInput, RoleTag, SubjectKind, TagRecord, Trust,
    Vocabulary, NX_TAXONOMY_VERSION,
};
use nexus_detect::registry::{FormatRegistry, SafetyClass};
use nexus_detect::rules::{combine, Facts};
use nexus_detect::safetensors::read_safetensors_header;
use nexus_detect::sniff::{sniff_file, SniffReport};
use nexus_detect::tagger::tag;
use nexus_detect::task_roles::TaskRoleTable;
use nexus_detect::text::display_safe;
use nexus_detect::wave2::{summarise_header, HeaderSummary};
use serde::{Deserialize, Serialize};

/// Most records kept in memory. When the cache is full it is cleared, so it
/// cannot grow without bound (`CWE-400`).
pub const MAX_CACHE_ENTRIES: usize = 1024;

/// Longest relative path the explain route accepts, in bytes.
pub const MAX_RELATIVE_PATH: usize = 512;

/// Why a record could not be built. Each variant maps to a fixed message, so
/// no path or OS detail reaches a client (`CWE-209`).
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

/// User-assigned classification stored ONLY in the local overlay (`DR-03`
/// `"You said"`), never written into shared Tag Records (`UNX-SR-09`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserModelLabel {
    /// Subject digest (`sha256:<64 hex>`) or relative model key.
    pub subject_id: String,
    /// Allow-listed Hub task IDs chosen by the user.
    pub tasks: Vec<String>,
    /// Allow-listed role IDs chosen by the user.
    pub roles: Vec<String>,
    /// Optional short user note (`<= 256` bytes, display-safe, path-free).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    /// UTC timestamp when set.
    pub updated_at: String,
}

/// One thing a model part can be used for, and what it needs for that.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PartNeed {
    /// Capability id of the task-to-roles table (`UNX-TAX-11`).
    pub capability: String,
    /// What is missing, in words.
    pub missing: Vec<String>,
}

/// Everything detection found for one file. The explain route returns all of
/// it; the inspect route returns `record` plus additive summary fields.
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
    /// Store provenance classification (`DR-05`).
    pub store: StoreClassification,
    /// Header-derived memory & hardware fit estimate (`DR-06`, `UNX-DET-13`).
    pub fit: FitEstimate,
    /// Actionable refusal guidance when `safety_class == S2` (`DR-07`, `UNX-FMT-11`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub refusal_guidance: Option<RefusalGuidance>,
    /// Untrusted ModelSpec / Civitai usage hints when present (`UNX-TAX-09`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub image_hints: Option<ImageUsageHints>,
    /// Machine-local readiness state per task (`UNX-TAX-10`).
    pub local_status: Vec<LocalCapabilityStatus>,
    /// Truthful NEXUS capability aliases derived from `record` (`UNX-TAX-06`).
    pub derived_capabilities: Vec<String>,
    /// Ollama `/api/show` capability strings derived from `record` (`UNX-API-02`).
    pub ollama_capabilities: Vec<String>,
    /// Local `"You said"` user label overlay when present (`DR-03`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user_label: Option<UserModelLabel>,
    /// What the header of a whisper.cpp, NumPy or TensorFlow Lite file says (`UNX-FMT-10`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub header: Option<HeaderSummary>,
    /// For a file that is one part of a model: what it can be used for and what is still missing (`UNX-TAX-11`).
    /// Empty when the file completes a task on its own.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub part_needs: Vec<PartNeed>,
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
    /// Sniffed byte format (`gguf`, `safetensors`, `onnx`, `nxm-v2`, `nxm-v2.1` for a composite, ...).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sniffed_format: Option<String>,
    /// Store group label (`Ollama store`, `Hugging Face cache`, `Local files`, ...).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub store_group: Option<String>,
    /// Fit badge label (`Fits in memory`, `Needs offload`, `Too large`, `Fit unknown`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fit_badge: Option<String>,
}

impl TagSummary {
    fn pending() -> Self {
        Self {
            status: "pending",
            tasks: Vec::new(),
            arch: None,
            safety_class: None,
            sniffed_format: None,
            store_group: None,
            fit_badge: None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Stamp {
    len: u64,
    mtime_ns: u128,
}

/// In-memory cache of finished records plus machine-local user labels (`DR-03`).
#[derive(Debug, Default)]
pub struct TagCache {
    inner: Mutex<HashMap<String, (Stamp, Arc<Explained>)>>,
    user_labels: Mutex<BTreeMap<String, UserModelLabel>>,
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
            if map.len() >= MAX_CACHE_ENTRIES && !map.contains_key(&key) {
                map.clear();
            }
            map.insert(key, (stamp, value));
        }
    }

    /// Stores a validated `"You said"` user label in the local overlay (`DR-03`)
    /// without altering `Derived` tags on the `TagRecord`.
    pub fn set_user_label(
        &self,
        relative_key: &str,
        tasks: Vec<String>,
        roles: Vec<String>,
        note: Option<String>,
    ) -> Result<UserModelLabel, TagError> {
        let _ = validate_relative(relative_key)?;
        let vocab = Vocabulary::builtin();
        let lists = vocab.lists();
        let clean_tasks: Vec<String> = tasks
            .into_iter()
            .filter(|t| lists.tasks.contains(t))
            .take(16)
            .collect();
        let clean_roles: Vec<String> = roles
            .into_iter()
            .filter(|r| lists.roles.contains(r))
            .take(16)
            .collect();
        let clean_note = note.and_then(|n| {
            let (s, _) = display_safe(&n);
            let trimmed = s.trim();
            if trimmed.is_empty() || looks_local(trimmed) {
                None
            } else {
                Some(trimmed.chars().take(256).collect())
            }
        });
        let label = UserModelLabel {
            subject_id: relative_key.to_string(),
            tasks: clean_tasks,
            roles: clean_roles,
            note: clean_note,
            updated_at: utc_timestamp(SystemTime::now()),
        };
        if let Ok(mut labels) = self.user_labels.lock() {
            if labels.len() >= MAX_CACHE_ENTRIES && !labels.contains_key(relative_key) {
                return Err(TagError::Unreadable);
            }
            labels.insert(relative_key.to_string(), label.clone());
        }
        // Invalidate cached Explained entry so next read reflects the overlay.
        if let Ok(mut map) = self.inner.lock() {
            map.remove(relative_key);
        }
        Ok(label)
    }

    /// Reads any local `"You said"` user label for `relative_key`.
    pub fn get_user_label(&self, relative_key: &str) -> Option<UserModelLabel> {
        self.user_labels.lock().ok()?.get(relative_key).cloned()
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
                sniffed_format: e.sniff.format_label(),
                store_group: Some(e.store.kind.display_label().to_string()),
                fit_badge: Some(e.fit.badge_label.clone()),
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
pub fn validate_relative(raw: &str) -> Result<PathBuf, TagError> {
    if raw.is_empty()
        || raw.len() > MAX_RELATIVE_PATH
        || raw.contains('\0')
        || raw.contains('\\')
        || raw.chars().any(char::is_control)
    {
        return Err(TagError::BadPath);
    }
    let p = Path::new(raw);
    if !p.components().all(|c| matches!(c, Component::Normal(_))) {
        return Err(TagError::BadPath);
    }
    Ok(p.to_path_buf())
}

/// Declared numbers of a verified NEXUS manifest that the record builder has
/// no input for (it reads them from GGUF metadata only).
struct NativeHints {
    layers: u64,
    width: u64,
    context: u64,
    encoding: String,
}

/// Detection facts from a verified NEXUS `.nexus` v1 / `.nxm` v2 manifest
/// (mock audit MA-19): the tensor table (names, shapes, dtypes) and a few
/// declared keys (`general.architecture`, `nexus.architecture.kind`,
/// `nexus.source.format`, `nexus.quant_policy`, `tokenizer.ggml.tokens.count`).
///
/// # Security
/// Opens from the already confined handle (no second path lookup, CWE-367);
/// `rel` is only the extension/display hint. A container whose manifest or
/// Merkle root does not verify yields `None` (fail closed, CWE-345). At most
/// 200 000 tensors are taken (CWE-400).
fn facts_from_native_container(
    file: &mut std::fs::File,
    rel: &Path,
    fmt: &str,
) -> Option<(Facts, NativeHints)> {
    let c = nexus_ollama::UniversalContainer::open_from_handle(rel.to_path_buf(), file).ok()?;
    let m = c.nexus_manifest()?;
    let mut f = Facts {
        format: Some(fmt.to_string()),
        ..Facts::default()
    };
    for t in m
        .tensors
        .iter()
        .take(nexus_detect::fingerprint::MAX_SCANNED)
    {
        f.tensors.insert(
            t.name.clone(),
            nexus_detect::rules::TensorFact {
                dtype: format!("{:?}", t.dtype).to_ascii_uppercase(),
                shape: t.shape.iter().map(|&d| d as u64).collect(),
            },
        );
    }
    let kind = serde_json::to_value(m.architecture.kind)
        .ok()
        .and_then(|v| v.as_str().map(str::to_string))
        .unwrap_or_default();
    f.metadata.insert("nexus.architecture.kind".into(), kind);
    f.metadata
        .insert("general.architecture".into(), m.architecture.family.clone());
    f.metadata
        .insert("nexus.source.format".into(), m.source.format.clone());
    f.metadata
        .insert("nexus.quant_policy".into(), m.source.quant_policy.clone());
    f.metadata.insert(
        "tokenizer.ggml.tokens.count".into(),
        m.architecture.vocab_size.to_string(),
    );
    let hints = NativeHints {
        layers: m.architecture.num_layers as u64,
        width: m.architecture.hidden_size as u64,
        context: m.architecture.max_seq_len as u64,
        encoding: m.source.quant_policy.to_ascii_lowercase(),
    };
    Some((f, hints))
}

/// Builds (or returns from the cache) everything detection finds for
/// `relative` inside `models_dir`, using default host RAM (`16 GiB` fallback
/// when caller does not specify [`explain_with_budget`]).
pub fn explain(
    cache: &TagCache,
    models_dir: &Path,
    relative: &str,
) -> Result<Arc<Explained>, TagError> {
    explain_with_budget(cache, models_dir, relative, 16 * 1024 * 1024 * 1024, None)
}

/// Builds (or returns from the cache) full detection, lineage, refusal guidance,
/// and hardware fit estimate against `host_ram_bytes` / `host_vram_bytes`.
pub fn explain_with_budget(
    cache: &TagCache,
    models_dir: &Path,
    relative: &str,
    host_ram_bytes: u64,
    host_vram_bytes: Option<u64>,
) -> Result<Arc<Explained>, TagError> {
    let rel = validate_relative(relative)?;
    let root = ApprovedRoot::new(models_dir).map_err(|_| TagError::NotFound)?;
    let limits = Limits::default();
    let mut file = root.open(&rel, &limits).map_err(|_| TagError::NotFound)?;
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
    let mut report = sniff_file(&mut file, registry, &limits).map_err(|_| TagError::Unreadable)?;
    let len = file.len;

    // Parse headers only for S0/S1 bounded formats (`gguf`, `safetensors`, `onnx`);
    // S2 pickle/archive formats are never parsed beyond Stage 1 (`UNX-SR-01`).
    let mut gguf = None;
    let mut gguf_tensors = Vec::new();
    let mut st = None;
    let mut onnx_hdr = None;
    let mut piper_cfg = None;
    let mut facts = Facts::default();
    let mut native: Option<NativeHints> = None;
    let mut header = None;

    if report.safety_class != Some(SafetyClass::S2) {
        match report.format.as_deref() {
            Some("gguf") => {
                let h = read_gguf_header(&mut file.file, len, &limits)
                    .map_err(|_| TagError::Unreadable)?;
                let t = read_gguf_tensors(&mut file.file, len, &h, &limits)
                    .map_err(|_| TagError::Unreadable)?;
                facts = facts_from_gguf(&h, &t, Some("gguf"));
                gguf = Some(h);
                gguf_tensors = t;
            }
            Some(fmt @ ("safetensors" | "safetensors-nx")) => {
                let h = read_safetensors_header(&mut file.file, len, &limits)
                    .map_err(|_| TagError::Unreadable)?;
                facts = facts_from_safetensors(&h, Some(fmt));
                st = Some(h);
            }
            // Mock audit MA-19: our own containers are read through the same
            // confined handle; the manifest is only used after its SHA-256
            // (and the `.nxm` v2 segment Merkle root) verified.
            Some(fmt @ ("nexus-v1" | "nxm-v2")) => {
                if let Some((f, hints)) = facts_from_native_container(&mut file.file, &rel, fmt) {
                    facts = f;
                    native = Some(hints);
                }
            }
            Some("onnx") => {
                if let Ok(h) = read_onnx_reader(&mut file.file, len, &limits) {
                    if h.has_unsafe_external_data() {
                        // SECURITY: external_data attempted path escape (CVE-2024-27318, UNX-SR-04).
                        report.safety_class = Some(SafetyClass::S2);
                        report.default_action = Some("refuse-with-guidance".into());
                        report.guidance = Some(
                            "Refused: ONNX initializer external_data attempts to reference a path outside the model folder.".into(),
                        );
                    } else {
                        // Check optional confined Piper `<model>.onnx.json` sidecar (`UNX-FMT-14`).
                        let sidecar_rel = PathBuf::from(format!("{relative}.json"));
                        if let Ok(mut sc) = root.open(&sidecar_rel, &limits) {
                            if sc.len <= 2 * 1024 * 1024 {
                                let mut sc_buf = Vec::with_capacity(sc.len as usize);
                                if sc.file.read_to_end(&mut sc_buf).is_ok() {
                                    piper_cfg = parse_piper_onnx_json(&sc_buf).ok();
                                }
                            }
                        }
                        facts = facts_from_onnx(&h, piper_cfg.as_ref());
                        onnx_hdr = Some(h);
                    }
                }
            }
            // The other single-file formats: the header is shown, the file is not run. A header that does not parse
            // leaves the card without this block; the sniffed format above still stands.
            Some(fmt) => {
                header = summarise_header(fmt, &mut file.file).and_then(Result::ok);
            }
            // An `.npz` is a plain ZIP, which has no format id of its own.
            None if rel.extension().is_some_and(|e| e == "npz") => {
                header = summarise_header("npz", &mut file.file).and_then(Result::ok);
            }
            None => {}
        }
    }

    let tagged = tag(&facts);
    let hits = tagged.fingerprints;
    let outcome = if let Some(ref oh) = onnx_hdr {
        let onnx_struct = derive_onnx_structural_outcome(oh, piper_cfg.as_ref());
        combine(&[tagged.outcome, onnx_struct])
    } else {
        tagged.outcome
    };

    file.file
        .seek(SeekFrom::Start(0))
        .map_err(|_| TagError::Unreadable)?;
    let subject_id = content_digest(&mut file.file).map_err(|_| TagError::Unreadable)?;

    let store = classify_store_layout(&rel);
    let display = rel.file_name().and_then(|n| n.to_str()).map(str::to_string);
    let input = RecordInput {
        kind: SubjectKind::Component,
        subject_id: &subject_id,
        display_name: display.as_deref(),
        sniff: &report,
        gguf: gguf.as_ref(),
        gguf_tensors: &gguf_tensors,
        safetensors: st.as_ref(),
        rules: Some(&outcome),
        integrity: Integrity::NotCovered,
        provenance: store.kind.to_provenance(),
        total_bytes: Some(len),
        location: None,
        generated_at: SystemTime::now(),
    };
    let (mut record, dropped) = build_record(&input, vocab).map_err(|_| TagError::Internal)?;

    // MA-19: numbers a verified NEXUS manifest declares. Zero means "not
    // declared"; the encoding is the conversion's quantisation policy and is
    // kept only when it is a plain token (display-safe, CWE-116).
    if let Some(h) = native {
        let pos = |n: u64| (n > 0).then_some(n);
        record.architecture.layers = record.architecture.layers.or(pos(h.layers));
        record.architecture.width = record.architecture.width.or(pos(h.width));
        record.architecture.context = record.architecture.context.or(pos(h.context));
        if record.format.encoding == "unknown"
            && !h.encoding.is_empty()
            && h.encoding.len() <= 32
            && h.encoding
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || c == b'_' || c == b'-')
        {
            record.format.encoding = h.encoding;
            record.unknowns.retain(|u| u != "encoding");
        }
    }

    // Enrich `derived_from` lineage (`UNX-DET-17`) and GGUF kind roles (`UNX-FMT-15`).
    let lineage = extract_producer_lineage(gguf.as_ref(), st.as_ref(), None, None, None);
    for edge in lineage {
        if !record
            .architecture
            .derived_from
            .iter()
            .any(|d| d.target == edge.target && d.relation == edge.relation)
        {
            record.architecture.derived_from.push(edge);
        }
    }
    if let Some(ref gh) = gguf {
        let kind_report = classify_gguf_kind(gh);
        for role in kind_report.roles {
            if !record.roles.iter().any(|r| r.role == role) {
                record.roles.push(RoleTag {
                    component: subject_id.clone(),
                    role,
                    trust: Trust::Declared,
                });
            }
        }
    }
    if let Some(role) = header.as_ref().and_then(|h| h.role) {
        if !record.roles.iter().any(|r| r.role == role) {
            record.roles.push(RoleTag {
                component: subject_id.clone(),
                role: role.to_string(),
                trust: Trust::Declared,
            });
        }
    }
    if let Some(ref pv) = piper_cfg {
        if let Some(sr) = pv.sample_rate_hz {
            if let Some(ref mut res) = record.resources {
                res.sample_rate_hz = Some(sr);
            }
        }
    }

    let part = to_part(display.as_deref().unwrap_or("file"), &hits);
    let capabilities = check_capabilities(&[part], CapabilityPack::builtin(), vocab)
        .map(|r| summarise_by_task(&r))
        .unwrap_or_default();

    // What a part of a model still needs. A text model always comes with its tokenizer, inside a GGUF or beside a
    // safetensors file, and no rule gives a role for it: count it as there, or every chat model would look unfinished.
    let mut roles: std::collections::BTreeSet<String> =
        record.roles.iter().map(|r| r.role.clone()).collect();
    if ["llm", "embedder", "reranker"]
        .iter()
        .any(|r| roles.contains(*r))
    {
        roles.insert("tokenizer".into());
    }
    // An adapter file does not say here whether its base model makes images or text, and the table only has the row
    // for images.
    roles.remove("lora");
    let part_needs = TaskRoleTable::builtin()
        .map(|t| t.needs_of_part(&roles))
        .unwrap_or_default()
        .into_iter()
        .map(|(capability, missing)| PartNeed {
            capability,
            missing,
        })
        .collect();

    let fit = estimate_model_fit(&record, host_ram_bytes, host_vram_bytes, None);
    // An unknown fit has no total; 0 bytes would read as "needs no memory".
    if let Some(ref mut res) = record.resources {
        res.estimated_ram_bytes =
            (fit.total_estimated_bytes > 0).then_some(fit.total_estimated_bytes);
    }
    let refusal_guidance = build_refusal_guidance(&report);
    let image_hints = extract_image_usage_hints(st.as_ref(), None);
    let local_status = evaluate_local_capability_status(&record, &[], &fit, false);
    let derived_capabilities = derive_legacy_nexus_capabilities(&record);
    let ollama_capabilities = derive_ollama_capabilities(&record);
    let user_label = cache.get_user_label(relative);

    let out = Arc::new(Explained {
        file: relative.to_string(),
        sniff: report,
        fingerprints: hits,
        record,
        dropped_tags: dropped,
        capabilities,
        store,
        fit,
        refusal_guidance,
        image_hints,
        local_status,
        derived_capabilities,
        ollama_capabilities,
        user_label,
        header,
        part_needs,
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
            .map(|f| serde_json::json!({ "id": f.id, "name": f.name, "safety_class": f.safety_class, "default_action": f.default_action }))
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
    fn taxonomy_lists_are_non_empty_and_user_labels_filter_unknown_ids() {
        let t = taxonomy();
        assert_eq!(t["nx_taxonomy_version"], NX_TAXONOMY_VERSION);
        assert!(!t["capability_rules"].as_array().unwrap().is_empty());
        assert!(!t["formats"].as_array().unwrap().is_empty());

        let cache = TagCache::new();
        let lbl = cache
            .set_user_label(
                "mystery.bin",
                vec!["text-generation".into(), "not-a-real-task".into()],
                vec!["llm".into(), "evil-role".into()],
                Some("Classified by operator".into()),
            )
            .unwrap();
        assert_eq!(lbl.tasks, vec!["text-generation"]);
        assert_eq!(lbl.roles, vec!["llm"]);
    }
}
