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
        // UNX-DET-03: real-file fixtures for the two families whose published
        // checkpoints are safetensors (generated from pinned GitHub commits by
        // scripts/unx-gen-github-fixtures.py). The other two families stay
        // table-confirmed (see table_confirmed below).
        (
            "textual-inversion-embedding",
            vec!["image.textual-inversion"],
        ),
        ("upscaler-esrgan-legacy", vec!["image.upscaler"]),
        // UNX-DET-03 2026-12-08: real-file fixtures for the last two families
        // (scripts/unx-fetch-headers.py, huggingface.co at pinned revisions).
        ("vocoder-bigvgan-ups", vec!["speech.vocoder"]),
        ("audio-codec-dac-16khz", vec!["speech.audio-codec"]),
    ])
}

/// Fingerprints confirmed on tensor-name tables from pinned reference code
/// rather than on a real-file fixture. Each maps to the pinned sources it was
/// read from; docs/qa/unx-det03-table-confirmations.md holds the full log.
/// The textual-inversion and upscaler families now have real-file fixtures
/// (scripts/unx-gen-github-fixtures.py) and are no longer table-confirmed only.
fn table_confirmed() -> BTreeMap<&'static str, &'static str> {
    // Since 2026-12-08 every family has a real-file fixture; none is
    // table-confirmed only. The inline-table tests below stay as extra cases.
    BTreeMap::new()
}

/// Facts built from an inline table, for the table-confirmed fingerprints.
fn table_facts(rows: &[(&str, &[u64])]) -> Facts {
    let mut f = Facts::default();
    for (k, shape) in rows {
        f.tensors.insert(
            (*k).to_string(),
            TensorFact {
                dtype: "F32".to_string(),
                shape: (*shape).to_vec(),
            },
        );
    }
    f
}

fn ids_of(f: &Facts) -> Vec<String> {
    fingerprint(f).into_iter().map(|h| h.id).collect()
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
    // Every fixture-confirmed fingerprint has a passing real fixture; every
    // other fixture is a failing one.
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
        // UNX-DET-03: the two families with real-file fixtures from pinned
        // GitHub commits now have passing real fixtures.
        "image.textual-inversion",
        "image.upscaler",
        "speech.vocoder",
        "speech.audio-codec",
    ] {
        assert!(fired_somewhere.contains(fp), "{fp} has a passing fixture");
    }
    // Every table-confirmed fingerprint stays silent on all 30 real fixtures
    // (they are its failing fixtures until their real-file fixtures are generated).
    for (fp, src) in table_confirmed() {
        assert!(
            !fired_somewhere.contains(fp),
            "{fp} fired on a real fixture but is table-confirmed only ({src})"
        );
    }
}

#[test]
fn textual_inversion_one_or_two_tiny_embeddings() {
    let one = table_facts(&[("cat", &[4, 768])]);
    let hits = fingerprint(&one);
    assert_eq!(ids_of(&one), vec!["image.textual-inversion"]);
    assert_eq!(hits[0].props["embedding_width"], 768);
    assert_eq!(hits[0].props["tokens"], 4);

    let pair = table_facts(&[("cat", &[1, 768]), ("dog", &[1, 768])]);
    assert_eq!(ids_of(&pair), vec!["image.textual-inversion"]);

    // Refusals: three tensors, a large tensor, adapter keys, a convolution
    // table, disagreeing widths.
    for (name, refused) in [
        (
            "three tensors",
            vec![
                ("a", &[1, 768][..]),
                ("b", &[1, 768][..]),
                ("c", &[1, 768][..]),
            ],
        ),
        ("large rows", vec![("big", &[2000, 768][..])]),
        (
            "adapter keys",
            vec![
                ("emb.lora_down.weight", &[4, 768][..]),
                ("emb.lora_up.weight", &[768, 4][..]),
            ],
        ),
        (
            "convolution table",
            vec![("conv.weight", &[3, 3, 3, 3][..])],
        ),
        (
            "disagreeing widths",
            vec![("a", &[1, 768][..]), ("b", &[1, 1024][..])],
        ),
    ] {
        assert!(
            !ids_of(&table_facts(&refused)).contains(&"image.textual-inversion".to_string()),
            "textual-inversion must refuse {name}"
        );
    }
}

#[test]
fn upscaler_residual_dense_layouts() {
    // RRDB_trunk layout (xinntao/ESRGAN RRDBNet_arch.py): six trunk blocks of
    // three RDBs of five convolutions, two upconv layers -> 4x.
    let mut f = Facts::default();
    for g in 0..6u64 {
        for rdb in 1..=3u64 {
            for conv in 1..=5u64 {
                f.tensors.insert(
                    format!("RRDB_trunk.{g}.RDB{rdb}.conv{conv}.0.weight"),
                    TensorFact {
                        dtype: "F32".into(),
                        shape: vec![64, 64, 3, 3],
                    },
                );
            }
        }
    }
    f.tensors.insert(
        "upconv1.weight".into(),
        TensorFact {
            dtype: "F32".into(),
            shape: vec![64, 256, 3, 3],
        },
    );
    f.tensors.insert(
        "upconv2.weight".into(),
        TensorFact {
            dtype: "F32".into(),
            shape: vec![64, 256, 3, 3],
        },
    );
    assert_eq!(ids_of(&f), vec!["image.upscaler"]);
    let hits = fingerprint(&f);
    assert_eq!(hits[0].props["rdb_blocks"], 6);
    assert_eq!(hits[0].props["upscale_factor"], 4);

    // Legacy checkpoint layout: model.N.sub.M.RDBK.convL.J.weight, no upconv
    // names -> no scale measured.
    let mut legacy = Facts::default();
    for g in 0..23u64 {
        for rdb in 1..=3u64 {
            for conv in 1..=5u64 {
                legacy.tensors.insert(
                    format!("model.1.sub.{g}.RDB{rdb}.conv{conv}.{conv}.weight"),
                    TensorFact {
                        dtype: "F32".into(),
                        shape: vec![64, 64, 3, 3],
                    },
                );
            }
        }
    }
    assert_eq!(ids_of(&legacy), vec!["image.upscaler"]);
    let hits = fingerprint(&legacy);
    assert_eq!(hits[0].props["rdb_blocks"], 23);
    assert!(!hits[0].props.contains_key("upscale_factor"));

    // Refusal: fewer than four RDB groups is not an upscaler.
    let mut few = Facts::default();
    for g in 0..3u64 {
        for rdb in 1..=3u64 {
            few.tensors.insert(
                format!("RRDB_trunk.{g}.RDB{rdb}.conv1.0.weight"),
                TensorFact {
                    dtype: "F32".into(),
                    shape: vec![64, 64, 3, 3],
                },
            );
        }
    }
    assert!(
        ids_of(&few).is_empty(),
        "upscaler must refuse few RDB groups"
    );
}

#[test]
fn det03_real_file_fixtures_fire_their_fingerprints() {
    // UNX-DET-03: the textual-inversion and upscaler families now have real-file
    // fixtures generated from pinned GitHub commits (scripts/unx-gen-github-fixtures.py),
    // not just inline tensor tables. Each must fire exactly its fingerprint and
    // measure the expected properties on the real tensor names.
    let ti = load("textual-inversion-embedding");
    let hits = fingerprint(&ti);
    assert_eq!(ids_of(&ti), vec!["image.textual-inversion"]);
    assert_eq!(hits[0].props["embedding_width"], 768);
    assert_eq!(hits[0].props["tokens"], 37);

    let up = load("upscaler-esrgan-legacy");
    let hits = fingerprint(&up);
    assert_eq!(ids_of(&up), vec!["image.upscaler"]);
    // The legacy ESRGAN layout: 6 RDB groups, 90 RDB conv keys, no upconv names
    // (so no upscale factor is measured - fail closed).
    assert_eq!(hits[0].props["rdb_blocks"], 6);
    assert!(!hits[0].props.contains_key("upscale_factor"));

    // 2026-12-08: BigVGAN (MIT) in the original HiFi-GAN key layout: 80 mel bins.
    let voc = load("vocoder-bigvgan-ups");
    let hits = fingerprint(&voc);
    assert_eq!(ids_of(&voc), vec!["speech.vocoder"]);
    assert_eq!(hits[0].props["mel_bins"], 80);
    assert!(hits[0].props["upsample_stages"] >= 4);

    // 2026-12-08: DAC 16 kHz in the Transformers layout (quantizer.quantizers.*).
    let dac = load("audio-codec-dac-16khz");
    let hits = fingerprint(&dac);
    assert_eq!(ids_of(&dac), vec!["speech.audio-codec"]);
    assert_eq!(hits[0].props["quantiser_layers"], 12);
}

#[test]
fn vocoder_hifi_gan_layouts() {
    // Plain HiFi-GAN keys (jik876/hifi-gan models.py).
    let plain = table_facts(&[
        ("conv_pre.weight", &[512, 80, 7]),
        ("conv_post.weight", &[512, 1, 7]),
        ("ups.0.0.weight", &[512, 256, 8]),
        ("ups.1.0.weight", &[512, 256, 8]),
        ("resblocks.0.convs1.0.weight", &[256, 256, 3]),
        ("resblocks.0.convs1.1.weight", &[256, 256, 3]),
    ]);
    assert_eq!(ids_of(&plain), vec!["speech.vocoder"]);
    let hits = fingerprint(&plain);
    assert_eq!(hits[0].props["mel_bins"], 80);
    assert_eq!(hits[0].props["upsample_stages"], 2);

    // The LTX Audio form ComfyUI detects: keys under vocoder. / vocoder.vocoder.
    let prefixed = table_facts(&[
        ("vocoder.conv_pre.weight", &[512, 100, 7]),
        ("vocoder.conv_post.weight", &[512, 1, 7]),
        ("vocoder.ups.0.0.weight", &[512, 256, 8]),
        ("vocoder.resblocks.0.convs1.0.weight", &[256, 256, 3]),
        ("vocoder.resblocks.0.convs1.1.weight", &[256, 256, 3]),
    ]);
    assert_eq!(ids_of(&prefixed), vec!["speech.vocoder"]);
    assert_eq!(fingerprint(&prefixed)[0].props["mel_bins"], 100);

    // Refusals: missing conv_post, or an image-style rank-4 conv_pre.
    let no_post = table_facts(&[
        ("conv_pre.weight", &[80, 512, 7]),
        ("ups.0.0.weight", &[512, 256, 8]),
        ("resblocks.0.convs1.0.weight", &[256, 256, 3]),
    ]);
    assert!(
        ids_of(&no_post).is_empty(),
        "vocoder must refuse without conv_post"
    );
    let rank4 = table_facts(&[
        ("conv_pre.weight", &[3, 80, 3, 3]),
        ("conv_post.weight", &[3, 1, 3, 3]),
        ("ups.0.0.weight", &[8, 4, 3, 3]),
        ("resblocks.0.convs1.0.weight", &[4, 4, 3, 3]),
    ]);
    assert!(
        ids_of(&rank4).is_empty(),
        "vocoder must refuse rank-4 convs"
    );
}

#[test]
fn audio_codec_encoder_quantiser_decoder() {
    // EnCodec layout: SEANet encoder/decoder as encoder.model.*/decoder.model.*,
    // RVQ codebooks under quantizer.{vq.}layers.*._codebook.embed.
    let encodec = table_facts(&[
        ("encoder.model.1.block.1.conv.weight", &[128, 128, 3, 3]),
        ("decoder.model.1.block.1.conv.weight", &[128, 128, 3, 3]),
        ("quantizer.vq.layers.0._codebook.embed", &[1024, 128]),
        ("quantizer.vq.layers.1._codebook.embed", &[1024, 128]),
    ]);
    assert_eq!(ids_of(&encodec), vec!["speech.audio-codec"]);
    assert_eq!(fingerprint(&encodec)[0].props["quantiser_layers"], 2);

    // DAC layout: encoder.block.*/decoder.block.* with quantizer.codebook.
    let dac = table_facts(&[
        ("encoder.block.1.layer.1.conv.weight", &[64, 64, 3, 1]),
        ("decoder.block.1.layer.1.conv.weight", &[64, 64, 3, 1]),
        ("quantizer.codebook.weight", &[1024, 64]),
    ]);
    assert_eq!(ids_of(&dac), vec!["speech.audio-codec"]);
    assert_eq!(fingerprint(&dac)[0].props["quantiser_layers"], 1);

    // Refusal: a T5-like encoder/decoder file has no quantiser -> silent.
    let t5 = table_facts(&[
        (
            "encoder.block.0.layer.0.SelfAttention.q.weight",
            &[1024, 1024],
        ),
        (
            "decoder.block.0.layer.0.SelfAttention.q.weight",
            &[1024, 1024],
        ),
    ]);
    assert!(
        ids_of(&t5).is_empty(),
        "audio-codec must refuse without a quantiser"
    );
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
            "model.layers.0.self_attn.q_proj.weight",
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
    // RRB-W2-01: tied embeddings store no head. The decoder is still found, with
    // lower confidence, because the final norm, MLP and output projection show it.
    let mut t = load("tinyllama-1.1b-chat");
    let with_head = fingerprint(&t)
        .iter()
        .find(|h| h.id == "text.decoder.transformers")
        .map(|h| h.confidence)
        .expect("decoder with head");
    assert!(t.tensors.remove("lm_head.weight").is_some());
    let tied = fingerprint(&t)
        .iter()
        .find(|h| h.id == "text.decoder.transformers")
        .map(|h| h.confidence)
        .expect("decoder without head");
    assert!(tied < with_head);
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

/// Mock audit MA-19: a decoder inside our own `.nexus` / `.nxm` container is a
/// language model; the rule needs the native format and the verified
/// manifest's architecture kind, so the same names in any other format (or a
/// manifest without a kind) do not match.
#[test]
fn nexus_container_decoder() {
    let mut f = table_facts(&[
        ("token_embd.weight", &[49152, 576]),
        ("layers.0.attn.q_proj.weight", &[576, 576]),
        ("layers.29.attn.q_proj.weight", &[576, 576]),
        ("output_norm.weight", &[576]),
    ]);
    f.format = Some("nxm-v2".into());
    f.metadata
        .insert("nexus.architecture.kind".into(), "dense_transformer".into());
    f.metadata
        .insert("general.architecture".into(), "llama".into());
    assert!(
        ids_of(&f).contains(&"text.decoder.nexus".to_string()),
        "{:?}",
        ids_of(&f)
    );
    // `layers` counts the distinct block indexes present (0 and 29 here).
    assert_eq!(prop(&f, "text.decoder.nexus", "layers"), Some(2));
    assert_eq!(prop(&f, "text.decoder.nexus", "hidden_width"), Some(576));

    let mut other = f.clone();
    other.format = Some("safetensors".into());
    assert!(!ids_of(&other).contains(&"text.decoder.nexus".to_string()));
    let mut no_kind = f.clone();
    no_kind.metadata.remove("nexus.architecture.kind");
    assert!(!ids_of(&no_kind).contains(&"text.decoder.nexus".to_string()));
    let mut bad_kind = f;
    bad_kind
        .metadata
        .insert("nexus.architecture.kind".into(), "<script>".into());
    assert!(!ids_of(&bad_kind).contains(&"text.decoder.nexus".to_string()));
}
