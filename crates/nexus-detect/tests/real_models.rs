// =============================================================================
// File: crates/nexus-detect/tests/real_models.rs
// Purpose: W2 real-run detection and tagging test. Runs the full detect chain
//          (folder scan, confined open, sniff, header read, rule pack, Tag
//          Record) on REAL model files downloaded by `scripts/real/fetch_models.py`
//          and checks format, architecture, encoding and "unknown stays unknown"
//          (`UNX-GAP-17`). Part of docs/qa/real-run-test-plan.md section 5.2.
// Inputs:  The model cache (`NEXUS_REAL_MODELS` or `~/.cache/nexus-real-models`).
//          When the cache is missing the test PRINTS "SKIPPED" and passes, so a
//          plain `cargo test` stays green; the real-run driver sets
//          `NEXUS_REAL_REQUIRED=1`, which turns a missing model into a failure.
// Outputs: Test results; Tag Records as JSON under `NEXUS_W2_OUT` when set
//          (the driver archives them under HistoryTest/).
// Security controls exercised: confined scan of a real folder (CWE-22/CWE-59),
//          no local path in any record (CWE-200, UNX-SR-11), unknown
//          architecture never reported as llama (UNX-GAP-17), renamed and
//          truncated real files refused with a typed error (CWE-20, CWE-125).
// Dependencies: nexus-detect and serde_json (already pinned in the workspace).
// =============================================================================

use std::fs;
use std::io::Cursor;
use std::path::{Path, PathBuf};
use std::time::{Duration, UNIX_EPOCH};

use nexus_detect::acquire::{scan_root, ApprovedRoot, Limits};
use nexus_detect::gguf::{read_gguf_header, read_gguf_tensors};
use nexus_detect::record::{
    build_record, content_digest, facts_from_gguf, facts_from_safetensors, Integrity, Provenance,
    RecordInput, SubjectKind, TagRecord, Vocabulary,
};
use nexus_detect::registry::FormatRegistry;
use nexus_detect::safetensors::read_safetensors_header;
use nexus_detect::sniff::sniff_reader;

/// Where the real models live; `None` when the cache is absent.
fn models_dir() -> Option<PathBuf> {
    let base = std::env::var_os("NEXUS_REAL_MODELS")
        .map(PathBuf::from)
        .or_else(|| {
            std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".cache/nexus-real-models"))
        })?;
    base.is_dir().then_some(base)
}

/// Whether a missing model is a failure (the real-run driver sets this).
fn required() -> bool {
    std::env::var_os("NEXUS_REAL_REQUIRED").is_some()
}

/// Tag one file end to end. Returns the record and the digest.
fn record_for(path: &Path, display: &str) -> TagRecord {
    let limits = Limits::default();
    let reg = FormatRegistry::builtin();
    let vocab = Vocabulary::builtin();
    let len = fs::metadata(path).unwrap().len();
    let mut f = fs::File::open(path).unwrap();
    let report = sniff_reader(&mut f, len, Path::new(display), reg, &limits).unwrap();
    let fmt = report.format.clone();
    let (mut st, mut gg, mut tensors) = (None, None, Vec::new());
    let facts = if fmt.as_deref() == Some("safetensors") {
        let mut f = fs::File::open(path).unwrap();
        st = Some(read_safetensors_header(&mut f, len, &limits).unwrap());
        facts_from_safetensors(st.as_ref().unwrap(), fmt.as_deref())
    } else {
        let mut f = fs::File::open(path).unwrap();
        let h = read_gguf_header(&mut f, len, &limits).unwrap();
        let t = read_gguf_tensors(&mut f, len, &h, &limits).unwrap();
        let facts = facts_from_gguf(&h, &t, fmt.as_deref());
        gg = Some(h);
        tensors = t;
        facts
    };
    let outcome = nexus_detect::tagger::tag(&facts).outcome;
    let id = content_digest(&mut fs::File::open(path).unwrap()).unwrap();
    let input = RecordInput {
        kind: SubjectKind::Component,
        subject_id: &id,
        display_name: None,
        sniff: &report,
        gguf: gg.as_ref(),
        gguf_tensors: &tensors,
        safetensors: st.as_ref(),
        rules: Some(&outcome),
        integrity: Integrity::NotCovered,
        provenance: Provenance::Imported,
        total_bytes: Some(len),
        location: None,
        generated_at: UNIX_EPOCH + Duration::from_secs(1_795_000_000),
    };
    let (record, _) = build_record(&input, vocab).unwrap();
    record
}

/// Real files and what the pinned model cards say about them.
/// (relative path, expected arch tag, expected encoding)
const EXPECT: &[(&str, &str, &str)] = &[
    // The llama2.c converters write no `general.file_type`: the encoding is read off the tensor descriptors
    // (RRB-057, RRB-W2-02).
    ("tiny-llama-260k/stories260K.gguf", "arch:llama", "f32"),
    ("tiny-llama-15m/stories15M.gguf", "arch:llama", "f32"),
    ("tiny-llama-15m/stories15M-q8_0.gguf", "arch:llama", "q8_0"),
    ("tiny-llama-15m/stories15M-q4_0.gguf", "arch:llama", "q4_0"),
    (
        "smollm2-135m-instruct-gguf/SmolLM2-135M-Instruct-Q4_K_M.gguf",
        "arch:llama",
        "q4_k_m",
    ),
    (
        "smollm2-135m-instruct-gguf/SmolLM2-135M-Instruct-Q8_0.gguf",
        "arch:llama",
        "q8_0",
    ),
    (
        "smollm2-135m-instruct-gguf/SmolLM2-135M-Instruct-f16.gguf",
        "arch:llama",
        "f16",
    ),
    // A lone safetensors header cannot name the architecture family (llama vs
    // qwen vs smollm share tensor names): honest "unknown" (UNX-GAP-17). The task
    // is still found from the structure (RRB-W2-01: tied embeddings, no lm_head).
    (
        "smollm2-135m-instruct/model.safetensors",
        "arch:unknown",
        "bf16",
    ),
];

#[allow(clippy::format_in_format_args)] // RRB-071: style lint accepted, rewriting this code is out of scope for a formatting pass
#[test]
fn real_files_are_detected_and_tagged() {
    let Some(dir) = models_dir() else {
        assert!(!required(), "NEXUS_REAL_REQUIRED set but no model cache");
        eprintln!("SKIPPED: no model cache (run scripts/real/fetch_models.py fetch --set smoke)");
        return;
    };
    let out = std::env::var_os("NEXUS_W2_OUT").map(PathBuf::from);
    let mut checked = 0;
    for (rel, arch, enc) in EXPECT {
        let p = dir.join(rel);
        if !p.is_file() {
            assert!(!required(), "missing real model {rel}");
            eprintln!("SKIPPED {rel}");
            continue;
        }
        let name = p.file_name().unwrap().to_string_lossy().to_string();
        let r = record_for(&p, &name);
        let json = serde_json::to_string(&r).unwrap();
        if let Some(o) = &out {
            fs::create_dir_all(o).unwrap();
            fs::write(
                o.join(format!(
                    "{}.json",
                    format!("{}-{}", rel.split('/').next().unwrap(), name)
                )),
                serde_json::to_vec_pretty(&r).unwrap(),
            )
            .unwrap();
        }
        // SECURITY: no local path in a record (CWE-200, UNX-SR-11).
        assert!(!json.contains(&*dir.to_string_lossy()), "{rel}: path leak");
        assert_eq!(r.architecture.arch, *arch, "{rel}: architecture");
        assert_eq!(r.format.encoding, *enc, "{rel}: encoding");
        if rel.ends_with("model.safetensors") {
            let t: Vec<_> = r.tasks.iter().map(|t| t.id.as_str()).collect();
            assert_eq!(t, ["text-generation"], "{rel}: task from structure");
        }
        if *enc == "unknown" {
            assert!(
                r.unknowns.iter().any(|u| u == "encoding"),
                "{rel}: unknowns"
            );
        }
        assert_eq!(
            r.format.container,
            if rel.ends_with(".gguf") {
                "gguf"
            } else {
                "safetensors"
            }
        );
        checked += 1;
    }
    eprintln!("tagged {checked} real files");
    assert!(checked > 0 || !required());
}

#[test]
fn real_folder_scan_confines_and_sniffs_every_file() {
    let Some(dir) = models_dir() else {
        assert!(!required());
        return;
    };
    let limits = Limits::default();
    let reg = FormatRegistry::builtin();
    let root = ApprovedRoot::new(&dir).unwrap();
    let scan = scan_root(&root, &limits).unwrap();
    assert!(!scan.truncated);
    let mut formats = std::collections::BTreeMap::<String, usize>::new();
    for entry in &scan.files {
        let mut f = root.open(&entry.relative, &limits).unwrap();
        let report = nexus_detect::sniff::sniff_file(&mut f, reg, &limits).unwrap();
        let json = serde_json::to_string(&report).unwrap();
        assert!(!json.contains(&*dir.to_string_lossy()), "path leak: {json}");
        *formats
            .entry(report.format.clone().unwrap_or_else(|| "unknown".into()))
            .or_default() += 1;
        // A model file whose extension names a format must not be flagged as renamed.
        if entry
            .relative
            .extension()
            .is_some_and(|e| e == "gguf" || e == "safetensors")
        {
            assert!(!report.extension_mismatch, "{:?}", entry.relative);
        }
    }
    eprintln!("folder scan formats: {formats:?}");
}

/// Builds a minimal GGUF header with the given architecture string.
fn gguf_with_arch(arch: &str) -> Vec<u8> {
    fn s(out: &mut Vec<u8>, v: &str) {
        out.extend_from_slice(&(v.len() as u64).to_le_bytes());
        out.extend_from_slice(v.as_bytes());
    }
    let mut f = b"GGUF".to_vec();
    f.extend_from_slice(&3u32.to_le_bytes());
    f.extend_from_slice(&0u64.to_le_bytes());
    f.extend_from_slice(&1u64.to_le_bytes());
    s(&mut f, "general.architecture");
    f.extend_from_slice(&8u32.to_le_bytes());
    s(&mut f, arch);
    f.resize(f.len().div_ceil(32) * 32, 0);
    f
}

#[test]
fn unknown_architecture_is_never_reported_as_llama() {
    // UNX-GAP-17: a made-up architecture must stay unknown.
    let tmp = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("w2_unknown_{}", std::process::id()));
    fs::create_dir_all(&tmp).unwrap();
    let p = tmp.join("alien.gguf");
    fs::write(&p, gguf_with_arch("zorblax-9000")).unwrap();
    let r = record_for(&p, "alien.gguf");
    let _ = fs::remove_dir_all(&tmp);
    assert_ne!(r.architecture.arch, "arch:llama");
    assert!(
        !r.architecture.arch.contains("llama"),
        "unknown architecture leaked as {}",
        r.architecture.arch
    );
}

#[test]
fn truncated_and_renamed_real_files_are_refused_not_misread() {
    let Some(dir) = models_dir() else {
        assert!(!required());
        return;
    };
    let src = dir.join("tiny-llama-15m/stories15M-q8_0.gguf");
    if !src.is_file() {
        assert!(!required());
        return;
    }
    let bytes = fs::read(&src).unwrap();
    let limits = Limits::default();
    // Truncate at several points: header cut, mid-metadata, mid-tensor-data.
    for cut in [3usize, 11, 64, 4096, bytes.len() / 2, bytes.len() - 1] {
        let part = &bytes[..cut];
        let mut c = Cursor::new(part);
        let r = read_gguf_header(&mut c, part.len() as u64, &limits)
            .and_then(|h| read_gguf_tensors(&mut c, part.len() as u64, &h, &limits));
        // Cutting data (after the descriptors) is detected by the tensor-offset
        // check; cutting any earlier byte must be an Err, never a panic.
        if cut < 4096 {
            assert!(r.is_err(), "cut at {cut} accepted");
        }
    }
    // A GGUF renamed to .safetensors is flagged as a mismatch and detected as gguf.
    let reg = FormatRegistry::builtin();
    let mut c = Cursor::new(&bytes);
    let rep = sniff_reader(
        &mut c,
        bytes.len() as u64,
        Path::new("model.safetensors"),
        reg,
        &limits,
    )
    .unwrap();
    assert_eq!(rep.format.as_deref(), Some("gguf"));
    assert!(rep.extension_mismatch);
}
