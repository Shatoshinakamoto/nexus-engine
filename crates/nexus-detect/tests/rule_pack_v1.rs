// =============================================================================
// File: crates/nexus-detect/tests/rule_pack_v1.rs
// Purpose: Accuracy test of the built-in tagger (structural fingerprints plus
//          rule pack v1, `UNX-DET-05`) against the measures of page 04
//          section 12, on the 30 real header fixtures in
//          `tests/fixtures/unx-headers/`.
//
//          The task measure compares against the Hub's own `pipeline_tag`.
//          Those were read from the Hub API at each pinned revision on
//          2026-11-25 and are written below. A fixture counts for the task
//          measure only where "structure allows a decision": the file is a
//          whole model. A component such as a VAE, a LoRA or an encoder inside
//          a pipeline repository inherits the repository's tag, which no file on
//          its own can show. Roles, modalities and base groups are checked on
//          every fixture against the hand-checked values below.
//
//          The test prints one report line per measure and fails when any
//          target is missed. The per-family unknown rate is printed.
// Inputs:  Fixture JSON files from the repository (reviewed data).
// Outputs: Test results and the report on stdout.
// Security controls exercised: no confident wrong answer for a base group
//          (CWE-345); every value emitted is in the pinned vocabularies.
// Dependencies: nexus-detect, serde_json (already pinned).
// =============================================================================

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use nexus_detect::rules::{Facts, TensorFact};
use nexus_detect::tagger::tag;

fn dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/unx-headers")
}

fn load(id: &str) -> Facts {
    let text = std::fs::read_to_string(dir().join(format!("{id}.json"))).unwrap();
    let v: serde_json::Value = serde_json::from_str(&text).unwrap();
    let mut f = Facts {
        format: v["format"].as_str().map(str::to_string),
        ..Facts::default()
    };
    if let Some(m) = v["metadata"].as_object() {
        for (k, x) in m {
            f.metadata.insert(
                k.clone(),
                x.as_str()
                    .map(str::to_string)
                    .unwrap_or_else(|| x.to_string()),
            );
        }
    }
    for (name, t) in v["tensors"].as_object().unwrap() {
        f.tensors.insert(
            name.clone(),
            TensorFact {
                dtype: t[0].as_str().unwrap().into(),
                shape: t[1]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|d| d.as_u64().unwrap())
                    .collect(),
            },
        );
    }
    f
}

/// One hand-checked expectation.
struct Expect {
    id: &'static str,
    /// Family for the unknown-rate report.
    family: &'static str,
    /// Hub `pipeline_tag` at the pinned revision, when the file is a whole model.
    hub_task: Option<&'static str>,
    /// Exact role set.
    roles: &'static [&'static str],
    /// Exact input and output modalities (empty when no task can be derived).
    modality_in: &'static [&'static str],
    modality_out: &'static [&'static str],
    /// Base group when structure decides it; `None` means it must stay unknown.
    base: Option<&'static str>,
}

const fn e(
    id: &'static str,
    family: &'static str,
    hub_task: Option<&'static str>,
    roles: &'static [&'static str],
    modality_in: &'static [&'static str],
    modality_out: &'static [&'static str],
    base: Option<&'static str>,
) -> Expect {
    Expect {
        id,
        family,
        hub_task,
        roles,
        modality_in,
        modality_out,
        base,
    }
}

fn expectations() -> Vec<Expect> {
    vec![
        e(
            "tinyllama-1.1b-chat",
            "text",
            Some("text-generation"),
            &["llm"],
            &["text"],
            &["text"],
            None,
        ),
        e(
            "qwen2.5-0.5b-instruct-q2_k",
            "text",
            Some("text-generation"),
            &["llm"],
            &["text"],
            &["text"],
            None,
        ),
        e(
            "all-minilm-l6-v2",
            "text",
            Some("sentence-similarity"),
            &["embedder"],
            &["text"],
            &["score", "vector"],
            None,
        ),
        e(
            "bge-reranker-base",
            "text",
            Some("text-classification"),
            &["reranker"],
            &["text"],
            &["labels", "score"],
            None,
        ),
        e(
            "whisper-tiny",
            "speech",
            Some("automatic-speech-recognition"),
            &["asr"],
            &["audio"],
            &["text"],
            None,
        ),
        e(
            "clip-vit-large-patch14",
            "vision",
            Some("zero-shot-image-classification"),
            &["text-encoder", "vision-encoder"],
            &["image", "text"],
            &["labels", "vector"],
            None,
        ),
        e(
            "sd15-unet",
            "image",
            None,
            &["denoiser-unet"],
            &["text"],
            &["image"],
            Some("base:sd1.5"),
        ),
        e("sd15-vae", "image", None, &["vae"], &[], &[], None),
        e(
            "sd15-text-encoder",
            "image",
            None,
            &["text-encoder"],
            &[],
            &[],
            None,
        ),
        e(
            "sd15-single-file",
            "image",
            Some("text-to-image"),
            &["checkpoint-bundle", "denoiser-unet", "text-encoder", "vae"],
            &["text"],
            &["image"],
            Some("base:sd1.5"),
        ),
        e(
            "sdxl-lightning-4step-unet",
            "image",
            None,
            &["denoiser-unet"],
            &["text"],
            &["image"],
            Some("base:sdxl"),
        ),
        e(
            "sdxl-lightning-4step-lora",
            "adapter",
            None,
            &["lora"],
            &[],
            &[],
            Some("base:sdxl"),
        ),
        e(
            "peft-tiny-bert-lora",
            "adapter",
            None,
            &["lora"],
            &[],
            &[],
            None,
        ),
        e(
            "controlnet-sd15-canny",
            "image",
            None,
            &["controlnet"],
            &[],
            &[],
            Some("base:sd1.5"),
        ),
        e(
            "mamba-130m",
            "text",
            Some("text-generation"),
            &["llm"],
            &["text"],
            &["text"],
            None,
        ),
        e(
            "bert-base-uncased",
            "text",
            Some("fill-mask"),
            &[],
            &["text"],
            &["text"],
            None,
        ),
        e(
            "sam-vit-base",
            "vision",
            Some("mask-generation"),
            &["segmenter"],
            &["image"],
            &["mask"],
            None,
        ),
        e(
            "llava-interleave-qwen-0.5b",
            "vision",
            Some("image-text-to-text"),
            &["llm", "mm-projector", "vision-encoder"],
            &["image", "text"],
            &["text"],
            None,
        ),
        e(
            "qwen1.5-moe-a2.7b-shard1",
            "text",
            Some("text-generation"),
            &["llm"],
            &["text"],
            &["text"],
            None,
        ),
        e(
            "mixtral-tiny",
            "text",
            Some("text-generation"),
            &["llm"],
            &["text"],
            &["text"],
            None,
        ),
        e(
            "wan2.1-t2v-1.3b",
            "video",
            Some("text-to-video"),
            &["denoiser-dit"],
            &["text"],
            &["video"],
            None,
        ),
        e(
            "ip-adapter-sd15",
            "adapter",
            None,
            &["ip-adapter"],
            &["image"],
            &[],
            Some("base:sd1.5"),
        ),
        e(
            "animatediff-motion-v1-5-2",
            "adapter",
            None,
            &["motion-module"],
            &[],
            &["video"],
            None,
        ),
        e(
            "depth-anything-v2-small-hf",
            "vision",
            Some("depth-estimation"),
            &["depth-estimator"],
            &["image"],
            &["depth"],
            None,
        ),
        e(
            "flux1-schnell-q2_k-gguf",
            "image",
            Some("text-to-image"),
            &["denoiser-dit"],
            &["text"],
            &["image"],
            None,
        ),
        e(
            "smolvlm-256m-mmproj-gguf",
            "vision",
            None,
            &["mm-projector", "vision-encoder"],
            &["image"],
            &[],
            None,
        ),
        e(
            "t5-v1_1-xxl-encoder-gguf",
            "image",
            None,
            &["text-encoder"],
            &["text"],
            &[],
            None,
        ),
        e(
            "sd3.5-medium-bundle",
            "image",
            None,
            &["checkpoint-bundle", "denoiser-dit", "text-encoder", "vae"],
            &["text"],
            &["image"],
            None,
        ),
        e(
            "textual-inversion-embedding",
            "adapter",
            None,
            &["textual-inversion"],
            &[],
            &[],
            None,
        ),
        e(
            "upscaler-esrgan-legacy",
            "image",
            None,
            &["upscaler"],
            &[],
            &[],
            None,
        ),
        // UNX-DET-03 2026-12-08: real-file fixtures for the speech families.
        e(
            "vocoder-bigvgan-ups",
            "speech",
            None,
            &["vocoder"],
            &[],
            &[],
            None,
        ),
        e(
            "audio-codec-dac-16khz",
            "speech",
            None,
            &["audio-codec"],
            &[],
            &[],
            None,
        ),
    ]
}

fn layer(hits: &[nexus_detect::rules::RuleHit], name: &str) -> BTreeSet<String> {
    hits.iter()
        .flat_map(|h| h.emit.iter())
        .filter(|e| e.layer == name)
        .map(|e| e.value.clone())
        .collect()
}

fn set(v: &[&str]) -> BTreeSet<String> {
    v.iter().map(|s| s.to_string()).collect()
}

fn pct(n: usize, d: usize) -> f64 {
    if d == 0 {
        100.0
    } else {
        100.0 * n as f64 / d as f64
    }
}

#[test]
fn rule_pack_v1_meets_the_phase_p1_targets_on_real_headers() {
    let all = expectations();
    // Every fixture in the manifest has an expectation, and no extra ones.
    let manifest: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(dir().join("SOURCES.json")).unwrap())
            .unwrap();
    let ids: BTreeSet<String> = manifest["sources"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["id"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(ids, all.iter().map(|x| x.id.to_string()).collect());

    let (mut task_ok, mut task_n) = (0, 0);
    let (mut role_ok, mut mod_ok, mut base_ok, mut base_n) = (0, 0, 0, 0);
    let mut confident_wrong_base = Vec::new();
    let mut misses = Vec::new();
    let mut unknown: BTreeMap<&str, (usize, usize)> = BTreeMap::new();
    for x in &all {
        let t = tag(&load(x.id));
        let hits = &t.outcome.hits;
        assert!(!t.outcome.polyglot, "{}: flagged as polyglot", x.id);
        let tasks = layer(hits, "task");
        let u = unknown.entry(x.family).or_default();
        u.1 += 1;
        if tasks.is_empty() {
            u.0 += 1;
        }
        if let Some(h) = x.hub_task {
            task_n += 1;
            if tasks.contains(h) {
                task_ok += 1;
            } else {
                misses.push(format!("{}: task {h} not in {tasks:?}", x.id));
            }
        }
        let roles = layer(hits, "role");
        if roles == set(x.roles) {
            role_ok += 1;
        } else {
            misses.push(format!("{}: roles {roles:?}", x.id));
        }
        let (mi, mo) = (layer(hits, "modality-in"), layer(hits, "modality-out"));
        if mi == set(x.modality_in) && mo == set(x.modality_out) {
            mod_ok += 1;
        } else {
            misses.push(format!("{}: modality {mi:?} -> {mo:?}", x.id));
        }
        let base: BTreeSet<String> = layer(hits, "base")
            .into_iter()
            .map(|b| {
                if b.starts_with("base:") {
                    b
                } else {
                    format!("base:{b}")
                }
            })
            .collect();
        match x.base {
            Some(want) => {
                base_n += 1;
                if base.len() == 1 && base.contains(want) {
                    base_ok += 1;
                } else if !base.is_empty() {
                    confident_wrong_base.push(format!("{}: {base:?}", x.id));
                } else {
                    misses.push(format!("{}: base unknown, want {want}", x.id));
                }
            }
            // SECURITY: a base the structure cannot decide must stay unknown.
            None => {
                if !base.is_empty() {
                    confident_wrong_base
                        .push(format!("{}: {base:?} where none is decidable", x.id));
                }
            }
        }
    }
    let n = all.len();
    println!("rule pack v1 accuracy on {n} real header fixtures (page 04 section 12):");
    println!(
        "  task agreement with the Hub pipeline_tag: {task_ok}/{task_n} = {:.1}% (target 97%)",
        pct(task_ok, task_n)
    );
    println!(
        "  role: {role_ok}/{n} = {:.1}% (target 98%)",
        pct(role_ok, n)
    );
    println!(
        "  modality: {mod_ok}/{n} = {:.1}% (target 99%)",
        pct(mod_ok, n)
    );
    println!(
        "  compatibility group: {base_ok}/{base_n} = {:.1}% (target 95%), confident wrong: {}",
        pct(base_ok, base_n),
        confident_wrong_base.len()
    );
    for (f, (u, t)) in &unknown {
        println!("  unknown task rate, {f}: {u}/{t}");
    }
    for m in &misses {
        println!("  miss: {m}");
    }
    assert!(
        pct(task_ok, task_n) >= 97.0,
        "task target missed: {misses:?}"
    );
    assert!(pct(role_ok, n) >= 98.0, "role target missed: {misses:?}");
    assert!(pct(mod_ok, n) >= 99.0, "modality target missed: {misses:?}");
    assert!(
        pct(base_ok, base_n) >= 95.0,
        "base target missed: {misses:?}"
    );
    assert!(confident_wrong_base.is_empty(), "{confident_wrong_base:?}");
}

/// Removing the tensor a structural rule needs stops it (fail closed).
#[test]
fn rules_stop_when_a_required_tensor_is_removed() {
    for (id, key) in [
        ("sam-vit-base", "vision_encoder.layers.0.attn.qkv.weight"),
        ("wan2.1-t2v-1.3b", "patch_embedding.weight"),
        ("flux1-schnell-q2_k-gguf", "single_blocks.0.linear1.weight"),
        (
            "mixtral-tiny",
            "model.layers.0.block_sparse_moe.gate.weight",
        ),
        ("depth-anything-v2-small-hf", "head.conv1.weight"),
        ("ip-adapter-sd15", "ip_adapter.1.to_k_ip.weight"),
    ] {
        let mut f = load(id);
        let before = tag(&f).outcome.hits.len();
        assert!(f.tensors.remove(key).is_some(), "{id}: {key}");
        let after = tag(&f).outcome.hits.len();
        assert!(
            after < before,
            "{id}: removing {key} left {after} of {before} hits"
        );
    }
}

/// A rank-5 patch embedding is required: a 4-dimensional one (an image model
/// with the same block names) does not become a video model.
#[test]
fn wan_rule_needs_a_video_patch_embedding() {
    let mut f = load("wan2.1-t2v-1.3b");
    f.tensors.get_mut("patch_embedding.weight").unwrap().shape = vec![1536, 16, 2, 2];
    let tasks = layer(&tag(&f).outcome.hits, "task");
    assert!(!tasks.contains("text-to-video"), "{tasks:?}");
}

/// Declared GGUF architecture alone gives only the architecture, marked as
/// metadata-only, so the record stores it as `declared` (UNX-SR-09).
#[test]
fn declared_architecture_is_metadata_only() {
    let mut f = Facts {
        format: Some("gguf".into()),
        ..Facts::default()
    };
    f.metadata
        .insert("general.architecture".into(), "flux".into());
    let t = tag(&f);
    assert_eq!(t.outcome.hits.len(), 1);
    assert!(t.outcome.hits[0].metadata_only);
    assert!(layer(&t.outcome.hits, "task").is_empty());
}

/// Page 03 section 9.2: the capability (emergence) rules must cover every task
/// that section 4.1 gives a phase. The exceptions are listed with their reason.
#[test]
fn every_phased_task_has_an_emergence_rule() {
    use nexus_detect::compat::CapabilityPack;
    let phased = [
        "audio-text-to-text",
        "image-text-to-text",
        "image-text-to-image",
        "image-text-to-video",
        "visual-question-answering",
        "video-text-to-text",
        "text-generation",
        "feature-extraction",
        "sentence-similarity",
        "text-ranking",
        "text-retrieval",
        "text-classification",
        "text-to-image",
        "image-to-image",
        "image-to-text",
        "image-feature-extraction",
        "zero-shot-image-classification",
        "depth-estimation",
        "keypoint-detection",
        "mask-generation",
        "text-to-video",
        "image-to-video",
        "automatic-speech-recognition",
        "text-to-speech",
        "voice-activity-detection",
        "text-to-audio",
        "audio-to-audio",
        "nx:voice-chat",
        "nx:ocr",
        "nx:speaker-diarization",
    ];
    // Not covered yet, on purpose (docs/features/nexus-detect.md, rule pack v1):
    // document-question-answering ("tag, later UNX-P3": any vision-language kit would
    // match, which would be a confident wrong answer) and video-to-video (UNX-P6: no
    // public layout is pinned yet). any-to-any is never produced from a kit (page 03).
    let covered: BTreeSet<String> = CapabilityPack::builtin()
        .rule_ids()
        .into_iter()
        .map(|(_, task)| task)
        .collect();
    let missing: Vec<&str> = phased
        .iter()
        .copied()
        .filter(|t| !covered.contains(*t))
        .collect();
    assert!(missing.is_empty(), "no emergence rule for {missing:?}");
    assert!(!covered.contains("any-to-any"));
}
