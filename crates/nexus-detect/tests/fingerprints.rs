// =============================================================================
// File: crates/nexus-detect/tests/fingerprints.rs
// Purpose: Confirms every structural fingerprint of `nexus_detect::fingerprint`
//          on real file headers (`UNX-DET-03`). The fixtures in
//          `tests/fixtures/unx-headers/` hold the tensor tables of 28 pinned
//          public model files, fetched header-only by
//          `scripts/unx-fetch-headers.py`. Each fingerprint must fire on its
//          passing fixtures and on no other fixture (the other 15 are its
//          failing fixtures), and measure the expected properties. Mutated
//          copies add failing cases for the required names.
// Inputs:  Fixture JSON files from the repository (reviewed data).
// Outputs: Test results only.
// Security controls exercised: fail-closed matching (CWE-1188); a full kit
//          built from real headers passes the compatibility checker and a
//          mismatched one does not (CWE-345).
// Dependencies: nexus-detect, serde_json (already pinned).
// =============================================================================

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use nexus_detect::compat::{check_capabilities, summarise_by_task, CapabilityPack, Completeness};
use nexus_detect::fingerprint::{as_rule_outcome, fingerprint, to_part};
use nexus_detect::record::Vocabulary;
use nexus_detect::rules::{Facts, TensorFact};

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

fn ids() -> Vec<String> {
    let v: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(dir().join("SOURCES.json")).unwrap())
            .unwrap();
    v["sources"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["id"].as_str().unwrap().to_string())
        .collect()
}

/// Expected fingerprint ids per fixture.
fn expected() -> BTreeMap<&'static str, Vec<&'static str>> {
    BTreeMap::from([
        ("tinyllama-1.1b-chat", vec!["text.decoder.transformers"]),
        ("qwen2.5-0.5b-instruct-q2_k", vec!["text.decoder.gguf"]),
        ("all-minilm-l6-v2", vec!["text.encoder.embedder"]),
        ("bge-reranker-base", vec!["text.encoder.reranker"]),
        ("whisper-tiny", vec!["speech.asr.whisper"]),
        ("clip-vit-large-patch14", vec!["vision.clip.contrastive"]),
        ("sd15-unet", vec!["image.denoiser.unet"]),
        ("sd15-vae", vec!["image.vae"]),
        ("sd15-text-encoder", vec!["text.encoder.clip-text"]),
        (
            "sd15-single-file",
            vec![
                "text.encoder.clip-text",
                "image.denoiser.unet",
                "image.vae",
                "bundle.checkpoint",
            ],
        ),
        ("sdxl-lightning-4step-unet", vec!["image.denoiser.unet"]),
        ("sdxl-lightning-4step-lora", vec!["adapter.lora"]),
        ("peft-tiny-bert-lora", vec!["adapter.lora"]),
        ("controlnet-sd15-canny", vec!["image.controlnet"]),
        ("mamba-130m", vec!["text.ssm.mamba"]),
        ("bert-base-uncased", vec!["text.encoder.masked-lm"]),
        // Added for the rule pack v1 (UNX-DET-05). Most have no fingerprint: the
        // rule pack covers them (tests/rule_pack_v1.rs). These rows prove that the
        // fingerprints stay silent on families they were not written for.
        ("sam-vit-base", vec![]),
        ("llava-interleave-qwen-0.5b", vec![]),
        ("qwen1.5-moe-a2.7b-shard1", vec![]),
        ("mixtral-tiny", vec!["text.decoder.transformers"]),
        ("wan2.1-t2v-1.3b", vec![]),
        ("ip-adapter-sd15", vec![]),
        ("animatediff-motion-v1-5-2", vec![]),
        ("depth-anything-v2-small-hf", vec![]),
        ("flux1-schnell-q2_k-gguf", vec![]),
        ("smolvlm-256m-mmproj-gguf", vec![]),
        ("t5-v1_1-xxl-encoder-gguf", vec![]),
        (
            "sd3.5-medium-bundle",
            vec!["text.encoder.clip-text", "image.vae"],
        ),
    ])
}

fn prop(f: &Facts, id: &str, key: &str) -> Option<u64> {
    fingerprint(f)
        .into_iter()
        .find(|h| h.id == id)
        .and_then(|h| h.props.get(key).copied())
}

#[test]
fn every_fixture_gets_exactly_its_fingerprints() {
    let exp = expected();
    let all = ids();
    assert_eq!(all.len(), exp.len(), "every fixture has an expectation");
    let mut fired_somewhere = BTreeSet::new();
    for id in &all {
        let got: BTreeSet<String> = fingerprint(&load(id)).into_iter().map(|h| h.id).collect();
        let want: BTreeSet<String> = exp[id.as_str()].iter().map(|s| s.to_string()).collect();
        assert_eq!(got, want, "fixture {id}");
        fired_somewhere.extend(got);
    }
    // Every fingerprint has a passing real fixture; every other fixture is a failing one.
    for fp in [
        "text.decoder.gguf",
        "text.decoder.transformers",
        "text.ssm.mamba",
        "text.encoder.embedder",
        "text.encoder.reranker",
        "text.encoder.masked-lm",
        "speech.asr.whisper",
        "vision.clip.contrastive",
        "text.encoder.clip-text",
        "image.denoiser.unet",
        "image.vae",
        "image.controlnet",
        "adapter.lora",
        "bundle.checkpoint",
    ] {
        assert!(fired_somewhere.contains(fp), "{fp} has a passing fixture");
    }
}

#[test]
fn measured_properties_match_the_published_architectures() {
    let q = load("qwen2.5-0.5b-instruct-q2_k");
    assert_eq!(prop(&q, "text.decoder.gguf", "vocab_size"), Some(151_936));
    assert_eq!(prop(&q, "text.decoder.gguf", "hidden_width"), Some(896));
    assert_eq!(prop(&q, "text.decoder.gguf", "layers"), Some(24));
    let t = load("tinyllama-1.1b-chat");
    assert_eq!(
        prop(&t, "text.decoder.transformers", "hidden_width"),
        Some(2048)
    );
    assert_eq!(prop(&t, "text.decoder.transformers", "layers"), Some(22));
    let w = load("whisper-tiny");
    assert_eq!(prop(&w, "speech.asr.whisper", "mel_bins"), Some(80));
    assert_eq!(prop(&w, "speech.asr.whisper", "vocab_size"), Some(51_865));
    let wh = fingerprint(&w);
    assert!(wh[0].features.contains(&"multilingual".to_string()));
    assert_eq!(
        prop(
            &load("bge-reranker-base"),
            "text.encoder.reranker",
            "label_count"
        ),
        Some(1)
    );
    assert_eq!(
        prop(
            &load("clip-vit-large-patch14"),
            "vision.clip.contrastive",
            "output_width"
        ),
        Some(768)
    );
    let u = load("sd15-unet");
    assert_eq!(prop(&u, "image.denoiser.unet", "input_channels"), Some(4));
    assert_eq!(
        prop(&u, "image.denoiser.unet", "cross_attention_width"),
        Some(768)
    );
    let x = fingerprint(&load("sdxl-lightning-4step-unet"));
    assert_eq!(x[0].props["cross_attention_width"], 2048);
    assert_eq!(x[0].base.as_deref(), Some("base:sdxl"));
    assert_eq!(
        prop(&load("sd15-vae"), "image.vae", "latent_channels"),
        Some(4)
    );
    assert_eq!(
        prop(
            &load("controlnet-sd15-canny"),
            "image.controlnet",
            "hint_channels"
        ),
        Some(3)
    );
    assert_eq!(
        prop(&load("sdxl-lightning-4step-lora"), "adapter.lora", "rank"),
        Some(64)
    );
    assert_eq!(
        prop(&load("peft-tiny-bert-lora"), "adapter.lora", "rank"),
        Some(8)
    );
    assert_eq!(
        prop(
            &load("sd15-text-encoder"),
            "text.encoder.clip-text",
            "output_width"
        ),
        Some(768)
    );
}

#[test]
fn removing_a_required_name_stops_each_fingerprint() {
    // Mutation fixtures: each real file minus the name its fingerprint needs.
    for (id, remove, fp) in [
        (
            "qwen2.5-0.5b-instruct-q2_k",
            "blk.0.attn_q.weight",
            "text.decoder.gguf",
        ),
        (
            "tinyllama-1.1b-chat",
            "lm_head.weight",
            "text.decoder.transformers",
        ),
        (
            "mamba-130m",
            "backbone.layers.0.mixer.dt_proj.weight",
            "text.ssm.mamba",
        ),
        (
            "whisper-tiny",
            "model.encoder.conv2.weight",
            "speech.asr.whisper",
        ),
        (
            "clip-vit-large-patch14",
            "logit_scale",
            "vision.clip.contrastive",
        ),
        ("sd15-vae", "encoder.conv_in.weight", "image.vae"),
        (
            "controlnet-sd15-canny",
            "controlnet_down_blocks.0.weight",
            "image.controlnet",
        ),
        (
            "sd15-text-encoder",
            "text_model.encoder.layers.0.self_attn.q_proj.weight",
            "text.encoder.clip-text",
        ),
    ] {
        let mut f = load(id);
        assert!(f.tensors.remove(remove).is_some(), "{id} has {remove}");
        assert!(
            !fingerprint(&f).iter().any(|h| h.id == fp),
            "{fp} without {remove}"
        );
    }
    // A UNet whose up blocks are gone looks like a ControlNet trunk: not a denoiser.
    let mut u = load("sd15-unet");
    u.tensors.retain(|k, _| !k.starts_with("up_blocks."));
    assert!(fingerprint(&u).is_empty());
    // A LoRA with only down matrices is not a LoRA.
    let mut l = load("sdxl-lightning-4step-lora");
    l.tensors.retain(|k, _| !k.ends_with(".lora_up.weight"));
    assert!(fingerprint(&l).is_empty());
    // A GGUF encoder architecture with decoder-like names is not a decoder.
    let mut g = load("qwen2.5-0.5b-instruct-q2_k");
    g.metadata
        .insert("general.architecture".into(), "bert".into());
    assert!(fingerprint(&g).is_empty());
}

#[test]
fn real_parts_make_a_complete_kit_and_mismatches_are_caught() {
    let v = Vocabulary::builtin();
    let pack = CapabilityPack::builtin();
    let part = |id: &str, c: char| {
        let mut p = to_part(
            &format!("sha256:{}", c.to_string().repeat(64)),
            &fingerprint(&load(id)),
        );
        // Tokenizer vocabulary comes from tokenizer files (not tensors); the text
        // encoder's own row count stands in for it here.
        p.base_group = p.base_group.or_else(|| Some("base:sd1.5".into()));
        p
    };
    let mut tok = part("sd15-text-encoder", '5');
    tok.roles = vec!["tokenizer".into()];
    let kit = vec![
        part("sd15-unet", '1'),
        part("sd15-vae", '2'),
        part("sd15-text-encoder", '3'),
        tok.clone(),
    ];
    let s = summarise_by_task(&check_capabilities(&kit, pack, v).unwrap());
    let t2i = s.iter().find(|r| r.task == "text-to-image").unwrap();
    assert_eq!(
        t2i.completeness,
        Completeness::Complete,
        "{:?}",
        t2i.reasons
    );

    // Swap in the SDXL UNet: the 768-wide encoder does not fit 2048-wide cross-attention,
    // and the base groups differ.
    let mut wrong = kit.clone();
    wrong[0] = part("sdxl-lightning-4step-unet", '4');
    let s = summarise_by_task(&check_capabilities(&wrong, pack, v).unwrap());
    let t2i = s.iter().find(|r| r.task == "text-to-image").unwrap();
    assert_eq!(t2i.completeness, Completeness::Incomplete);
    assert!(
        t2i.reasons.iter().any(|r| r.contains("cross-attention")),
        "{:?}",
        t2i.reasons
    );
}

#[test]
fn hits_become_a_valid_tag_record_outcome() {
    let o = as_rule_outcome(&fingerprint(&load("sd15-single-file")));
    assert!(!o.polyglot, "image parts of one checkpoint are one family");
    assert_eq!(o.pack_sha256.len(), 64);
    assert!(o
        .tags
        .iter()
        .any(|t| t.layer == "arch" && t.value == "arch:unet-ldm"));
    assert!(o
        .tags
        .iter()
        .any(|t| t.layer == "base" && t.value == "base:sd1.5"));
}
