//! `UNX-RUN-05`: the first external backend's contract - GGUF text with a
//! projector, embeddings, reranking and schema-constrained output.
//!
//! Security: NIST SP 800-53 SI-10, CWE-345, CWE-400 (bounded GGUF header reads, proven mmproj lineage).
//!
//! The backend itself is `llama-cpp-isolated` from the catalog
//! ([`crate::backend_protocol`]): a user-installed isolated worker per
//! `UNX-D6`, so the decode loop stays outside the bundled runtime. What
//! `UNX-RUN-05` owns is the contract the backend must satisfy, as data the
//! runtime serves and checks:
//!
//! - the **conformance matrix**: one row per claimed task, naming the
//!   `UNX-QA-03` suite that decides it and when that suite can pass. The
//!   done-when of page 09 - "conformance passes for each task and each
//!   declared feature" - is checked by `scripts/conformance-suite.py`
//!   against this matrix; the generation-heavy suites stay
//!   `blocked-without-model` until an engine actually runs (no toolchain in
//!   the development sandbox builds one).
//! - the **declared features** of page 07 section 5 (`BR-17` embedding and
//!   rerank, `BR-18` projector binding, `BR-36` schema-constrained output
//!   declared in the backend handshake), now carried on the backend
//!   manifest itself.
//! - the **GGUF load plan**: before any engine starts, the bounded readers
//!   of `nexus-detect` (`UNX-FMT-03`, `UNX-FMT-08`) decide whether the
//!   folder holds a loadable text model: architecture in the declared set,
//!   split shard groups complete with no header disagreement, an `mmproj`
//!   sidecar paired with proven lineage (`CWE-345` - the projector must be
//!   proven to belong to this language model, the rule
//!   `nexus_detect::compat` enforces for composites).
//! - the **schema-constraint descriptor**: what the neutral generation
//!   registry (`UNX-API-13`) already declares for this backend, plus the
//!   statement of today's `response_format` support (native since 2026-12-08).
//!
//! Nothing here decodes anything: the module reads headers only, and every
//! byte it touches passes through `nexus_detect`'s bounded readers.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use serde::Serialize;
use serde_json::json;

use crate::error::RuntimeError;
use crate::generation_schema;
use nexus_detect::acquire::Limits;
use nexus_detect::gguf::{self, GgufHeader, GgufMeta};
use nexus_detect::grouping::{self, ParsedShardFilename};

/// The first external backend (`UNX-D6`, isolated worker).
pub const FIRST_BACKEND_ID: &str = "llama-cpp-isolated";

/// Most `.gguf` entries one load plan reads before it stops and notes
/// `listing-truncated` (`CWE-400`).
pub const MAX_PLAN_FILES: usize = 256;

/// `general.architecture` values the text path of the first backend loads.
/// Embedding and rerank models of the same container reuse the set; the
/// embedding-only architectures are called out separately.
pub const TEXT_ARCHITECTURES: &[&str] = &[
    "llama",
    "qwen2",
    "qwen3",
    "phi3",
    "gemma2",
    "gemma3",
    "mistral3",
    "nomic-bert",
    "nomic-bert-moe",
    "jina-bert-v2",
];

/// Architectures that produce embeddings directly (pooling models).
pub const EMBEDDING_ARCHITECTURES: &[&str] = &["nomic-bert", "nomic-bert-moe", "jina-bert-v2"];

// =============================================================================
// 1. Declared features and the conformance matrix (BR-17, BR-18, BR-36)
// =============================================================================

/// One feature the first backend declares in its handshake (`BR-36`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DeclaredFeature {
    /// Stable feature id, as the handshake and the docs name it.
    pub id: &'static str,
    /// What the feature promises, in plain words.
    pub meaning: &'static str,
    /// The page-07 requirement that asked for it.
    pub page07: &'static str,
    /// The `UNX-QA-03` suite that decides it (empty when the format layer
    /// owns the check).
    pub suite: &'static str,
    /// The suite's kind, as `scripts/conformance-suite.py` declares it.
    pub suite_kind: &'static str,
    /// The honest statement of when the feature's check can pass.
    pub status: &'static str,
}

/// The declared features of the first backend, in handshake order.
pub fn declared_features() -> &'static [DeclaredFeature] {
    static FEATURES: &[DeclaredFeature] = &[
        DeclaredFeature {
            id: "gguf-sharded-loading",
            meaning: "a split GGUF shard set loads as one model: completeness and header agreement are checked before the engine starts",
            page07: "UNX-FMT-08",
            suite: "",
            suite_kind: "format-layer",
            status: "checked at load-plan time, before any engine starts",
        },
        DeclaredFeature {
            id: "mmproj-projector-binding",
            meaning: "an mmproj sidecar binds to the text model with proven lineage; this check does not decode a picture",
            page07: "BR-18",
            suite: "chat",
            suite_kind: "blocked-without-model",
            status: "binding and lineage are proven at load time; an answer about a picture needs a loaded vision model with its projector",
        },
        DeclaredFeature {
            id: "schema-constrained-output",
            meaning: "the backend handshake declares constrained output; the neutral schema's mapped subset is what the form offers",
            page07: "BR-36",
            suite: "generation-schema",
            suite_kind: "executable",
            status: "served natively since 2026-12-08: response_format json_object / json_schema decode under the constraint (json_constraint.rs); unsupported schema keywords are refused by name",
        },
        DeclaredFeature {
            id: "embeddings-space",
            meaning: "the backend serves the embeddings task and reports its embedding space",
            page07: "BR-17",
            suite: "embeddings",
            suite_kind: "blocked-without-model",
            status: "the route and the space descriptor exist; scoring waits on a loaded model",
        },
        DeclaredFeature {
            id: "rerank-score",
            meaning: "the backend serves the rerank task over query/document pairs",
            page07: "BR-17",
            suite: "rerank",
            suite_kind: "blocked-without-model",
            status: "the route exists; scoring waits on a loaded model",
        },
        DeclaredFeature {
            id: "streaming-chat",
            meaning: "stream=true is part of the declared OpenAI subset; chunks stream as they are produced",
            page07: "BR-17",
            suite: "chat",
            suite_kind: "blocked-without-model",
            status: "the dialect declares it; streaming decode waits on the engine",
        },
    ];
    FEATURES
}

/// One row of the conformance matrix: the task, the suite that decides it
/// and the honest statement of when the suite can pass.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ConformanceRow {
    /// The claimed task, as the catalog names it.
    pub task: &'static str,
    /// The `UNX-QA-03` suite id.
    pub suite: &'static str,
    /// The suite kind from `scripts/conformance-suite.py`.
    pub suite_kind: &'static str,
    /// The feature the row exercises.
    pub feature: &'static str,
    /// When the suite passes (the done-when, in plain words).
    pub when_it_passes: &'static str,
}

/// The conformance matrix of the first backend: one row per claimed task.
pub fn conformance_matrix() -> &'static [ConformanceRow] {
    static ROWS: &[ConformanceRow] = &[
        ConformanceRow {
            task: "text-generation",
            suite: "text-generation",
            suite_kind: "blocked-without-model",
            feature: "streaming-chat",
            when_it_passes: "when a GGUF text model is loaded and the engine runs the suite against the stated OpenAI subset",
        },
        ConformanceRow {
            task: "chat",
            suite: "chat",
            suite_kind: "blocked-without-model",
            feature: "streaming-chat",
            when_it_passes: "when a loaded model answers the Ollama-dialect chat with a message object",
        },
        ConformanceRow {
            task: "vision-qa",
            suite: "chat",
            suite_kind: "blocked-without-model",
            feature: "mmproj-projector-binding",
            when_it_passes: "the chat suite checks the image-parts contract; an answer about a picture needs a loaded vision model with its projector",
        },
        ConformanceRow {
            task: "embeddings",
            suite: "embeddings",
            suite_kind: "blocked-without-model",
            feature: "embeddings-space",
            when_it_passes: "when a loaded model embeds and the space descriptor matches the response",
        },
        ConformanceRow {
            task: "reranking",
            suite: "rerank",
            suite_kind: "blocked-without-model",
            feature: "rerank-score",
            when_it_passes: "when a loaded model scores query/document pairs in the route's declared order",
        },
    ];
    ROWS
}

/// Suite id -> kind, exactly as `scripts/conformance-suite.py` declares it
/// (`UNX-QA-03`). The Python mirror cross-checks this table against the
/// runner so the two can never drift apart.
pub fn suite_kinds() -> &'static BTreeMap<&'static str, &'static str> {
    static KINDS: std::sync::OnceLock<BTreeMap<&'static str, &'static str>> =
        std::sync::OnceLock::new();
    KINDS.get_or_init(|| {
        [
            ("text-generation", "blocked-without-model"),
            ("chat", "blocked-without-model"),
            ("tool-use", "blocked-without-model"),
            ("structured-output", "blocked-without-model"),
            ("reasoning", "blocked-without-model"),
            ("code", "blocked-without-model"),
            ("fill-in-middle", "blocked-without-model"),
            ("embeddings", "blocked-without-model"),
            ("rerank", "blocked-without-model"),
            ("speculative-preview", "executable"),
            ("generation-schema", "executable"),
            ("adapters-validate", "executable"),
            ("taxonomy-and-stores", "executable"),
            ("text-to-image", "declared"),
            ("text-to-speech", "declared"),
        ]
        .into_iter()
        .collect()
    })
}

/// The schema-constraint descriptor (`BR-36`): what the neutral registry
/// (`UNX-API-13`) declares for the first backend, plus today's honest
/// `response_format` stance read from the registry itself (never copied).
pub fn schema_constraint_descriptor() -> serde_json::Value {
    let schema = generation_schema::builtin();
    let support = schema
        .backend_support
        .iter()
        .find(|b| b.backend_id == FIRST_BACKEND_ID);
    // UNX-RUN-05 (2026-12-08): response_format moved from the refused list to the mapped list.
    let response_format_today = schema
        .openai_dialect
        .mapped
        .get("response_format")
        .or_else(|| schema.openai_dialect.refused.get("response_format"))
        .cloned()
        .unwrap_or_default();
    json!({
        "backend_id": FIRST_BACKEND_ID,
        "feature": "schema-constrained-output",
        "page07": "BR-36",
        "support_declared": support.is_some(),
        "mapped_params": support.map(|b| b.mapped_params.clone()).unwrap_or_default(),
        "samplers": support.map(|b| b.samplers.clone()).unwrap_or_default(),
        "schedulers": support.map(|b| b.schedulers.clone()).unwrap_or_default(),
        "notes": support.map(|b| b.notes.clone()).unwrap_or_default(),
        "response_format_today": response_format_today,
        "grammar_slot": "native: the chat route compiles json_schema into a byte-level recognizer that masks each decode step (json_constraint.rs); an isolated backend would map it to its own grammar argument",
    })
}

// =============================================================================
// 2. The GGUF load plan (bounded readers, refusals as findings)
// =============================================================================

/// The shard-set report of the primary model.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct ShardReport {
    /// Shared stem, when the primary is a split set.
    pub stem: Option<String>,
    /// Declared shard count, when split.
    pub expected: Option<u64>,
    /// Present 1-based shard indices.
    pub present: Vec<u64>,
    /// Missing 1-based shard indices.
    pub missing: Vec<u64>,
    /// True when the set is complete (single files are trivially complete).
    pub complete: bool,
    /// Header disagreements the shard evaluation found.
    pub disagreements: Vec<String>,
}

/// The projector report.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct MmprojReport {
    /// The sidecar file name.
    pub file: String,
    /// `proven` (both basenames present and equal), `refused` (present and
    /// different), or `unproven` (the sidecar names no basename).
    pub lineage: String,
}

/// The load plan a backend receives before it starts.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct GgufLoadPlan {
    /// The backend the plan is for.
    pub backend_id: String,
    /// The chosen primary text-model file.
    pub primary_file: String,
    /// `general.architecture`, as declared.
    pub architecture: Option<String>,
    /// `general.name`, as declared (display-safe already).
    pub model_name: Option<String>,
    /// `general.basename`, as declared.
    pub basename: Option<String>,
    /// Declared context length (`<arch>.context_length`).
    pub context_length: Option<u64>,
    /// Declared vocabulary size (`<arch>.vocab_size`).
    pub vocab_size: Option<u64>,
    /// A chat template is present (never rendered, only counted).
    pub has_chat_template: bool,
    /// The shard-set report.
    pub shards: ShardReport,
    /// The projector report, when an mmproj is paired.
    pub mmproj: Option<MmprojReport>,
    /// Named refusals; non-empty means the folder must not load.
    pub refusals: Vec<String>,
    /// Non-fatal notes.
    pub notes: Vec<String>,
    /// Tasks the plan makes eligible today (decode still waits on the engine).
    pub eligible_tasks: Vec<String>,
}

impl GgufLoadPlan {
    /// True when nothing refused the load.
    pub fn loadable(&self) -> bool {
        self.refusals.is_empty()
    }
}

fn meta_u64(header: &GgufHeader, key: &str) -> Option<u64> {
    match header.metadata.get(key) {
        Some(GgufMeta::Uint(v)) => Some(*v),
        Some(GgufMeta::Int(v)) if *v >= 0 => Some(*v as u64),
        _ => None,
    }
}

#[allow(dead_code)] // RRB-071: style lint accepted, rewriting this code is out of scope for a formatting pass
fn meta_str(header: &GgufHeader, key: &str) -> Option<String> {
    match header.metadata.get(key) {
        Some(GgufMeta::Str { text, .. }) => Some(text.clone()),
        _ => None,
    }
}

/// Builds the load plan for the folder `folder` (already confined by the
/// caller), optionally naming the primary model file. Header-only: tensor
/// descriptors and data are never read.
pub fn build_load_plan(
    folder: &Path,
    primary: Option<&str>,
    limits: &Limits,
) -> Result<GgufLoadPlan, RuntimeError> {
    let mut plan = GgufLoadPlan {
        backend_id: FIRST_BACKEND_ID.to_string(),
        ..Default::default()
    };

    // 1. List the .gguf files (bounded, sorted for determinism).
    let mut names: Vec<String> = Vec::new();
    let mut paths: BTreeMap<String, PathBuf> = BTreeMap::new();
    for entry in fs::read_dir(folder)? {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().to_string();
        if !name.to_ascii_lowercase().ends_with(".gguf") {
            continue;
        }
        if names.len() >= MAX_PLAN_FILES {
            plan.notes.push("listing-truncated".to_string());
            break;
        }
        names.push(name.clone());
        paths.insert(name, entry.path());
    }
    names.sort();

    // 2. Read every header (bounded); a refused header is a finding.
    let mut headers: Vec<(String, GgufHeader)> = Vec::new();
    for name in &names {
        let path = paths
            .get(name)
            .ok_or_else(|| RuntimeError::ModelNotFound(format!("load-plan listing lost {name}")))?;
        let len = fs::metadata(path)?.len();
        let mut file = fs::File::open(path)?;
        match gguf::read_gguf_header(&mut file, len, limits) {
            Ok(header) => headers.push((name.clone(), header)),
            Err(e) => plan.refusals.push(format!("header-refused:{name}:{e}")),
        }
    }

    // 3. Classify: text models versus mmproj sidecars (`UNX-FMT-08`).
    let is_text = |(name, header): &(String, GgufHeader)| {
        !grouping::is_mmproj_sidecar(
            name,
            header.declared.general_type.as_deref(),
            header.declared.has_clip_keys,
        )
    };
    let text_models: Vec<&(String, GgufHeader)> = headers.iter().filter(|h| is_text(h)).collect();
    let mmproj_models: Vec<&(String, GgufHeader)> =
        headers.iter().filter(|h| !is_text(h)).collect();

    // 4. Choose the primary.
    let chosen_name: String = match primary {
        Some(p) => {
            if !text_models.iter().any(|(n, _)| n == p) {
                plan.refusals
                    .push(format!("primary-is-not-a-text-model:{p}"));
            }
            p.to_string()
        }
        None => match text_models.first() {
            Some((n, _)) => n.clone(),
            None => {
                plan.refusals.push("no-gguf-text-model".to_string());
                String::new()
            }
        },
    };
    if text_models.len() > 1 {
        plan.notes.push(format!(
            "folder-holds-multiple-models:{};primary-selected:{chosen_name}",
            text_models.len()
        ));
    }
    plan.primary_file = chosen_name.clone();

    let primary_header = text_models
        .iter()
        .find(|(n, _)| *n == chosen_name)
        .map(|(_, h)| h);

    if let Some(header) = primary_header {
        plan.architecture = header.declared.architecture.clone();
        plan.model_name = header.declared.name.clone();
        plan.basename = header.declared.basename.clone();
        plan.has_chat_template = header.declared.has_chat_template;
        if let Some(arch) = &plan.architecture {
            plan.context_length = meta_u64(header, &format!("{arch}.context_length"));
            plan.vocab_size = meta_u64(header, &format!("{arch}.vocab_size"));
        }

        // 5. Architecture gate.
        match &plan.architecture {
            None => plan.refusals.push("architecture-undeclared".to_string()),
            Some(arch) if !TEXT_ARCHITECTURES.contains(&arch.as_str()) => {
                plan.refusals.push(format!("unknown-architecture:{arch}"));
            }
            _ => {}
        }

        // 6. Shard set (`UNX-FMT-08`): completeness and header agreement.
        let mut parsed_shards: Vec<(String, ParsedShardFilename, Option<u64>, u64)> = Vec::new();
        for (n, h) in &text_models {
            if let Some(parsed) = grouping::parse_gguf_shard_filename(n) {
                let split_count = h.declared.split.as_ref().map(|s| s.count);
                parsed_shards.push((n.clone(), parsed, split_count, h.tensor_count));
            }
        }
        if let Some((_, parsed, _, _)) = parsed_shards
            .iter()
            .find(|(n, _, _, _)| *n == chosen_name)
            .cloned()
        {
            let group: Vec<(ParsedShardFilename, Option<u64>, u64)> = parsed_shards
                .iter()
                .filter(|(_, p, _, _)| p.stem == parsed.stem)
                .map(|(_, p, c, t)| (p.clone(), *c, *t))
                .collect();
            let report = grouping::evaluate_gguf_shard_group(
                &parsed.stem,
                &group
                    .iter()
                    .map(|(p, c, t)| {
                        (
                            p.clone(),
                            Some(gguf::GgufSplit {
                                no: p.index_1based - 1,
                                count: c.unwrap_or(p.total),
                                tensors_count: None,
                            }),
                            *t,
                        )
                    })
                    .collect::<Vec<_>>(),
            );
            plan.shards = ShardReport {
                stem: Some(parsed.stem.clone()),
                expected: Some(report.expected_shards),
                present: report.present_shards.clone(),
                missing: report.missing_shards.clone(),
                complete: report.complete,
                disagreements: report.header_disagreements.clone(),
            };
            if !report.complete {
                plan.refusals.push(format!(
                    "shard-set-incomplete:missing-{:?}",
                    report.missing_shards
                ));
            }
            for d in &report.header_disagreements {
                plan.refusals.push(format!("shard-header-disagreement:{d}"));
            }
        } else {
            plan.shards.complete = true;
        }
    } else if !text_models.is_empty() {
        // The primary was named but is not a text model: no header facts.
        plan.shards.complete = true;
    }

    // 7. mmproj pairing and lineage (`CWE-345`, the compat rule).
    let pairings = grouping::pair_directory_sidecars(&names);
    if let Some(p) = pairings
        .iter()
        .find(|p| p.pairing_kind == "gguf-mmproj" && p.primary_file == chosen_name)
    {
        let lineage = match (
            plan.basename.clone(),
            mmproj_models
                .iter()
                .find(|(n, _)| *n == p.sidecar_file)
                .and_then(|(_, h)| h.declared.basename.clone()),
        ) {
            (Some(base), Some(side)) if base == side => "proven".to_string(),
            (Some(base), Some(side)) => {
                plan.refusals
                    .push(format!("projector-lineage-mismatch:{side}!={base}"));
                "refused".to_string()
            }
            _ => {
                plan.notes
                    .push("projector not proven to belong to this language model".to_string());
                "unproven".to_string()
            }
        };
        plan.mmproj = Some(MmprojReport {
            file: p.sidecar_file.clone(),
            lineage,
        });
    } else if !mmproj_models.is_empty() {
        plan.notes.push("mmproj-present-but-unpaired".to_string());
    }

    // 8. Task eligibility (decode itself still waits on the engine).
    if plan.loadable() {
        let arch = plan.architecture.clone().unwrap_or_default();
        if TEXT_ARCHITECTURES.contains(&arch.as_str()) && plan.shards.complete {
            plan.eligible_tasks.push("text-generation".to_string());
            plan.eligible_tasks.push("reranking".to_string());
            if EMBEDDING_ARCHITECTURES.contains(&arch.as_str()) {
                plan.eligible_tasks.push("embeddings".to_string());
            }
            if plan
                .mmproj
                .as_ref()
                .map(|m| m.lineage == "proven")
                .unwrap_or(false)
            {
                plan.eligible_tasks.push("vision-qa".to_string());
            }
        }
    }

    Ok(plan)
}

// =============================================================================
// 3. Tests (header-only fixtures, no decode)
// =============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    /// One GGUF key-value pair; `u64` (type 10) or string (type 8).
    enum Kv<'a> {
        U(u64),
        S(&'a str),
    }

    fn push_kv(out: &mut Vec<u8>, key: &str, value: &Kv<'_>) {
        out.extend((key.len() as u64).to_le_bytes());
        out.extend(key.as_bytes());
        match value {
            Kv::U(x) => {
                out.extend(10u32.to_le_bytes());
                out.extend(x.to_le_bytes());
            }
            Kv::S(s) => {
                out.extend(8u32.to_le_bytes());
                out.extend((s.len() as u64).to_le_bytes());
                out.extend(s.as_bytes());
            }
        }
    }

    /// A minimal GGUF v3 file: magic, version, no tensors, the given pairs.
    fn gguf_file(kvs: &[(&str, Kv<'_>)]) -> Vec<u8> {
        let mut buf = Vec::new();
        buf.extend(b"GGUF");
        buf.extend(3u32.to_le_bytes());
        buf.extend(0u64.to_le_bytes());
        buf.extend((kvs.len() as u64).to_le_bytes());
        for (key, value) in kvs {
            push_kv(&mut buf, key, value);
        }
        buf
    }

    fn text_model_kvs<'a>(
        basename: &'a str,
        shard: Option<(u64, u64)>,
    ) -> Vec<(&'static str, Kv<'a>)> {
        let mut kvs = vec![
            ("general.architecture", Kv::S("llama")),
            ("general.name", Kv::S("First Backend Model")),
            ("general.basename", Kv::S(basename)),
            ("general.type", Kv::S("model")),
            ("llama.context_length", Kv::U(4096)),
            ("llama.vocab_size", Kv::U(32000)),
        ];
        if let Some((no, count)) = shard {
            kvs.push(("split.no", Kv::U(no)));
            kvs.push(("split.count", Kv::U(count)));
            kvs.push(("split.tensors.count", Kv::U(4)));
        }
        kvs
    }

    fn write_file(dir: &Path, name: &str, bytes: &[u8]) {
        let path = dir.join(name);
        std::fs::write(path, bytes).expect("fixture write");
    }

    fn text_model(basename: &str, shard: Option<(u64, u64)>) -> Vec<u8> {
        gguf_file(&text_model_kvs(basename, shard))
    }

    fn mmproj_model(basename: Option<&str>) -> Vec<u8> {
        let mut kvs = vec![
            ("general.architecture", Kv::S("clip")),
            ("general.type", Kv::S("mmproj")),
            ("clip.embedding_dim", Kv::U(1152)),
        ];
        if let Some(b) = basename {
            kvs.push(("general.basename", Kv::S(b)));
        }
        gguf_file(&kvs)
    }

    #[test]
    fn load_plan_reads_a_complete_shard_set_with_a_paired_mmproj() {
        let dir = std::env::temp_dir().join("nexus-run05-complete");
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("fixture dir");
        write_file(
            &dir,
            "model-00001-of-00002.gguf",
            &text_model("First", Some((0, 2))),
        );
        write_file(
            &dir,
            "model-00002-of-00002.gguf",
            &text_model("First", Some((1, 2))),
        );
        write_file(
            &dir,
            "mmproj-model-00001-of-00002.gguf",
            &mmproj_model(Some("First")),
        );

        let plan = build_load_plan(&dir, None, &Limits::default()).expect("plan");
        assert!(plan.loadable(), "refusals: {:?}", plan.refusals);
        assert_eq!(plan.primary_file, "model-00001-of-00002.gguf");
        assert_eq!(plan.architecture.as_deref(), Some("llama"));
        assert_eq!(plan.context_length, Some(4096));
        assert_eq!(plan.vocab_size, Some(32000));
        assert!(plan.shards.complete);
        assert_eq!(plan.shards.missing, Vec::<u64>::new());
        assert_eq!(plan.shards.present, vec![1, 2]);
        let mmproj = plan.mmproj.as_ref().expect("mmproj paired");
        assert_eq!(mmproj.file, "mmproj-model-00001-of-00002.gguf");
        assert_eq!(mmproj.lineage, "proven");
        assert!(plan.eligible_tasks.contains(&"vision-qa".to_string()));
        assert!(plan.eligible_tasks.contains(&"text-generation".to_string()));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn load_plan_refuses_an_incomplete_shard_set() {
        let dir = std::env::temp_dir().join("nexus-run05-incomplete");
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("fixture dir");
        write_file(
            &dir,
            "model-00001-of-00002.gguf",
            &text_model("First", Some((0, 2))),
        );

        let plan = build_load_plan(&dir, None, &Limits::default()).expect("plan");
        assert!(!plan.loadable());
        assert!(
            plan.refusals
                .iter()
                .any(|r| r.starts_with("shard-set-incomplete")),
            "refusals: {:?}",
            plan.refusals
        );
        assert!(plan.eligible_tasks.is_empty());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn load_plan_refuses_an_unknown_or_undeclared_architecture() {
        let dir = std::env::temp_dir().join("nexus-run05-arch");
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("fixture dir");

        let mut unknown = text_model_kvs("Odd", None);
        unknown[0] = ("general.architecture", Kv::S("not-a-text-arch"));
        write_file(&dir, "odd.gguf", &gguf_file(&unknown));

        let plan = build_load_plan(&dir, None, &Limits::default()).expect("plan");
        assert!(
            plan.refusals
                .iter()
                .any(|r| r.starts_with("unknown-architecture")),
            "refusals: {:?}",
            plan.refusals
        );

        // An undeclared architecture is refused too.
        let dir2 = std::env::temp_dir().join("nexus-run05-arch2");
        let _ = fs::remove_dir_all(&dir2);
        fs::create_dir_all(&dir2).expect("fixture dir");
        let mut bare = text_model_kvs("Bare", None);
        bare.remove(0);
        write_file(&dir2, "bare.gguf", &gguf_file(&bare));
        let plan2 = build_load_plan(&dir2, None, &Limits::default()).expect("plan");
        assert!(plan2
            .refusals
            .contains(&"architecture-undeclared".to_string()));
        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&dir2);
    }

    #[test]
    fn load_plan_refuses_an_mmproj_folder_without_a_text_model() {
        let dir = std::env::temp_dir().join("nexus-run05-mmproj-only");
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("fixture dir");
        write_file(&dir, "mmproj-only.gguf", &mmproj_model(Some("First")));

        let plan = build_load_plan(&dir, None, &Limits::default()).expect("plan");
        assert!(!plan.loadable());
        assert!(plan.refusals.contains(&"no-gguf-text-model".to_string()));
        assert!(plan.eligible_tasks.is_empty());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn load_plan_flags_unproven_and_mismatched_projector_lineage() {
        // The sidecar names no basename: the lineage stays unproven.
        let dir = std::env::temp_dir().join("nexus-run05-lineage1");
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("fixture dir");
        write_file(&dir, "model.gguf", &text_model("First", None));
        write_file(&dir, "mmproj-model.gguf", &mmproj_model(None));
        let plan = build_load_plan(&dir, None, &Limits::default()).expect("plan");
        assert!(plan.loadable(), "refusals: {:?}", plan.refusals);
        let mmproj = plan.mmproj.as_ref().expect("paired");
        assert_eq!(mmproj.lineage, "unproven");
        assert!(
            plan.notes
                .iter()
                .any(|n| n.contains("projector not proven to belong")),
            "notes: {:?}",
            plan.notes
        );
        assert!(!plan.eligible_tasks.contains(&"vision-qa".to_string()));

        // A different basename: refused, the compat rule (CWE-345).
        let dir2 = std::env::temp_dir().join("nexus-run05-lineage2");
        let _ = fs::remove_dir_all(&dir2);
        fs::create_dir_all(&dir2).expect("fixture dir");
        write_file(&dir2, "model.gguf", &text_model("First", None));
        write_file(&dir2, "mmproj-model.gguf", &mmproj_model(Some("Other")));
        let plan2 = build_load_plan(&dir2, None, &Limits::default()).expect("plan");
        assert!(!plan2.loadable());
        assert!(
            plan2
                .refusals
                .iter()
                .any(|r| r.starts_with("projector-lineage-mismatch")),
            "refusals: {:?}",
            plan2.refusals
        );
        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&dir2);
    }

    #[test]
    fn schema_descriptor_surfaces_the_declared_support() {
        let descriptor = schema_constraint_descriptor();
        assert_eq!(descriptor["backend_id"], FIRST_BACKEND_ID);
        assert_eq!(descriptor["support_declared"], true);
        let mapped: Vec<String> = descriptor["mapped_params"]
            .as_array()
            .expect("mapped array")
            .iter()
            .map(|v| v.as_str().expect("string").to_string())
            .collect();
        assert!(mapped.contains(&"mirostat".to_string()));
        assert!(mapped.contains(&"min_p".to_string()));
        let today = descriptor["response_format_today"]
            .as_str()
            .expect("response_format text");
        assert!(today.contains("json_schema"), "{today}");
        assert_eq!(descriptor["page07"], "BR-36");
    }

    #[test]
    fn matrix_covers_the_claimed_tasks_and_known_suites() {
        let kinds = suite_kinds();
        assert_eq!(kinds.len(), 15);
        for row in conformance_matrix() {
            let kind = kinds
                .get(row.suite)
                .unwrap_or_else(|| panic!("suite {} is not in the runner's table", row.suite));
            assert_eq!(*kind, row.suite_kind, "kind drift for {}", row.suite);
        }
        let tasks: Vec<&str> = conformance_matrix().iter().map(|r| r.task).collect();
        assert_eq!(
            tasks,
            vec![
                "text-generation",
                "chat",
                "vision-qa",
                "embeddings",
                "reranking"
            ]
        );
        let features = declared_features();
        assert_eq!(features.len(), 6);
        let ids: Vec<&str> = features.iter().map(|f| f.id).collect();
        assert!(ids.contains(&"schema-constrained-output"));
        assert!(ids.contains(&"mmproj-projector-binding"));
        assert!(ids.contains(&"rerank-score"));
    }
}
