// =============================================================================
// File: crates/nexus-detect/src/fingerprint.rs
// Purpose: Stage 3 of detection, structural fingerprints (`UNX-DET-03`, page 04
//          section 5): recognise what a component is from its tensor table
//          alone (names, shapes, dtypes) and measure the properties the
//          compatibility checker needs (widths, channels, vocabulary sizes,
//          mel bins). Every fingerprint here is confirmed against a real file
//          header in `tests/fixtures/unx-headers/` (see
//          `crates/nexus-detect/tests/fingerprints.rs`) or, for four further
//          families (textual inversion, residual-dense upscalers, HiFi-GAN-style
//          vocoders and neural audio codecs), against tensor-name tables from
//          pinned reference code, documented in
//          `docs/qa/unx-det03-table-confirmations.md`; their real-file fixtures
//          are still to be generated.
// Inputs:  `rules::Facts` built from a safetensors or GGUF header.
// Outputs: `FingerprintHit`s; a `compat::Part` for a component; a
//          `RuleOutcome` so the Tag Record writer can use the hits directly.
// Trust boundary: Tensor names and shapes are attacker-controlled.
// Security controls:
//   - Pure functions over data: no I/O, no execution (UNX-SR-01).
//   - CWE-400: plain prefix/suffix matching (no regular expressions), at most
//     `MAX_SCANNED` names looked at per fingerprint, layer counts capped.
//   - CWE-190: no arithmetic on shapes beyond comparisons.
//   - Fail closed (CWE-1188): a fingerprint fires only when every required
//     name is present with the expected rank; a property is measured only
//     when its source tensor has the expected rank and, where several layers
//     carry it, all of them agree.
//   - Integrity: the outcome carries the SHA-256 of this source file, so a Tag
//     Record names the exact fingerprint code that produced it.
// Dependencies: sha2 (workspace-pinned) for the digest.
// =============================================================================

//! Structural fingerprints (`UNX-DET-03`).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;

use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::compat::{Part, PropValue};
use crate::rules::{ChosenTag, Emit, Facts, RuleHit, RuleOutcome, TensorFact};
use crate::sniff::Trust;

/// Version of the fingerprint set; part of the outcome's pack version.
pub const FINGERPRINT_VERSION: &str = "0.1.0";
/// Most tensor names one fingerprint looks at.
pub const MAX_SCANNED: usize = 200_000;

const SOURCE: &str = include_str!("fingerprint.rs");

/// SHA-256 of this file, lower-case hex.
pub fn fingerprint_sha256() -> &'static str {
    static D: OnceLock<String> = OnceLock::new();
    D.get_or_init(|| {
        Sha256::digest(SOURCE.as_bytes())
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    })
}

/// One fingerprint that matched.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct FingerprintHit {
    /// Stable id, for example `image.denoiser.unet`.
    pub id: String,
    /// Family for the polyglot check.
    pub family: String,
    /// Roles the component can play.
    pub roles: Vec<String>,
    /// Hub tasks it suggests on its own.
    pub tasks: Vec<String>,
    /// Intrinsic features it proves.
    pub features: Vec<String>,
    /// `arch:<family>` when the structure identifies it.
    pub arch: Option<String>,
    /// `base:<group>` when the structure identifies it.
    pub base: Option<String>,
    /// Measured properties.
    pub props: BTreeMap<String, u64>,
    /// Confidence in 0..=1.
    pub confidence: f64,
    /// What was seen, one line per piece of evidence (tensor names, shapes).
    pub evidence: Vec<String>,
}

impl FingerprintHit {
    fn new(id: &str, family: &str, confidence: f64) -> Self {
        Self {
            id: id.into(),
            family: family.into(),
            roles: Vec::new(),
            tasks: Vec::new(),
            features: Vec::new(),
            arch: None,
            base: None,
            props: BTreeMap::new(),
            confidence,
            evidence: Vec::new(),
        }
    }
    fn role(mut self, r: &str) -> Self {
        self.roles.push(r.into());
        self
    }
    fn task(mut self, t: &str) -> Self {
        self.tasks.push(t.into());
        self
    }
    fn arch(mut self, a: &str) -> Self {
        self.arch = Some(format!("arch:{a}"));
        self
    }
    fn prop(mut self, k: &str, v: Option<u64>) -> Self {
        if let Some(v) = v {
            self.props.insert(k.into(), v);
        }
        self
    }
    fn saw(mut self, e: impl Into<String>) -> Self {
        self.evidence.push(e.into());
        self
    }
}

// ----------------------------------------------------------------------------
// Helpers over the tensor table.
// ----------------------------------------------------------------------------

fn get<'f>(f: &'f Facts, k: &str) -> Option<&'f TensorFact> {
    f.tensors.get(k)
}

fn shape_of<'f>(f: &'f Facts, k: &str, rank: usize) -> Option<&'f [u64]> {
    get(f, k)
        .map(|t| t.shape.as_slice())
        .filter(|s| s.len() == rank)
}

fn names(f: &Facts) -> impl Iterator<Item = &String> + '_ {
    f.tensors.keys().take(MAX_SCANNED)
}

/// First key that is `suffix` or ends in `.suffix`; returns (prefix, key).
fn find_suffix<'f>(f: &'f Facts, suffix: &str) -> Option<(&'f str, &'f str)> {
    names(f).find_map(|k| {
        if k == suffix {
            Some(("", k.as_str()))
        } else {
            k.strip_suffix(suffix)
                .filter(|p| p.ends_with('.'))
                .map(|p| (p, k.as_str()))
        }
    })
}

fn any_prefix(f: &Facts, prefix: &str) -> bool {
    f.tensors
        .range(prefix.to_string()..)
        .next()
        .is_some_and(|(k, _)| k.starts_with(prefix))
}

fn any_contains(f: &Facts, needle: &str) -> bool {
    names(f).any(|k| k.contains(needle))
}

/// Number of distinct `N` in names `<prefix>N.` (capped at 10,000).
fn layer_count(f: &Facts, prefix: &str) -> Option<u64> {
    let mut set = BTreeSet::new();
    for (k, _) in f.tensors.range(prefix.to_string()..) {
        let Some(rest) = k.strip_prefix(prefix) else {
            break;
        };
        if let Some((n, _)) = rest.split_once('.') {
            if let Ok(n) = n.parse::<u64>() {
                set.insert(n);
            }
        }
        if set.len() >= 10_000 {
            break;
        }
    }
    (!set.is_empty()).then_some(set.len() as u64)
}

/// Dimension `axis` of every tensor whose name ends with `suffix`, when they all agree.
fn agreed_dim(f: &Facts, suffix: &str, rank: usize, axis: usize) -> Option<u64> {
    let mut v = None;
    for (k, t) in f.tensors.iter().take(MAX_SCANNED) {
        if k.ends_with(suffix) {
            if t.shape.len() != rank {
                return None;
            }
            let d = t.shape[axis];
            match v {
                None => v = Some(d),
                // SECURITY: disagreeing layers give no measurement (fail closed).
                Some(x) if x != d => return None,
                _ => {}
            }
        }
    }
    v
}

fn dims(s: &[u64]) -> String {
    format!("{s:?}")
}

// ----------------------------------------------------------------------------
// The fingerprints. Each is confirmed on the named real header fixture.
// ----------------------------------------------------------------------------

/// Encoder architectures that use the same GGUF names as decoders.
const GGUF_ENCODERS: [&str; 5] = [
    "bert",
    "nomic-bert",
    "jina-bert-v2",
    "t5encoder",
    "xlm-roberta",
];

/// GGUF decoder language model. Fixture: `qwen2.5-0.5b-instruct-q2_k`.
fn gguf_decoder(f: &Facts) -> Option<FingerprintHit> {
    let emb = shape_of(f, "token_embd.weight", 2)?;
    shape_of(f, "blk.0.attn_q.weight", 2)?;
    let arch = f.metadata.get("general.architecture").map(String::as_str);
    // SECURITY: encoders share these names; require a head or a decoder architecture.
    if arch.is_some_and(|a| GGUF_ENCODERS.contains(&a)) {
        return None;
    }
    let head = get(f, "output.weight").is_some();
    if !head && arch.is_none() {
        return None;
    }
    let mut h = FingerprintHit::new("text.decoder.gguf", "text", 0.95)
        .role("llm")
        .task("text-generation")
        .prop("vocab_size", Some(emb[0]))
        .prop("hidden_width", Some(emb[1]))
        .prop("layers", layer_count(f, "blk."))
        .saw(format!(
            "token_embd.weight {} and blk.N.attn_q.weight",
            dims(emb)
        ));
    h = if head {
        h.saw("output head output.weight")
    } else {
        h.saw("no output.weight; tied embedding for a decoder architecture")
    };
    if let Some(a) = arch {
        let a = a.to_ascii_lowercase();
        if a.bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_' || c == b'.')
        {
            h = h.arch(&a);
        }
    }
    Some(h)
}

/// A language model inside a NEXUS `.nexus` v1 or `.nxm` v2 container (mock audit MA-19).
///
/// The convert job writes canonical names (`token_embd.weight`,
/// `layers.N.attn.q_proj.weight`) and records the architecture kind in the
/// verified manifest; the runtime passes that kind as
/// `nexus.architecture.kind`. Without this rule every converted model was
/// listed as unknown. Fixture: SmolLM2-135M converted with policy `q8_0`.
///
/// # Security
/// Only manifest data that the container's SHA-256 manifest digest (and, for
/// `.nxm` v2, the segment Merkle root) already covers reaches this rule; it
/// fires only for the two native container formats (CWE-345).
fn nexus_decoder(f: &Facts) -> Option<FingerprintHit> {
    if !matches!(f.format.as_deref(), Some("nexus-v1" | "nxm-v2")) {
        return None;
    }
    let kind = f.metadata.get("nexus.architecture.kind")?;
    if !matches!(
        kind.as_str(),
        "dense_transformer" | "sparse_moe" | "mamba_ssm" | "hybrid_attention_ssm"
    ) {
        return None;
    }
    let emb = shape_of(f, "token_embd.weight", 2)?;
    let mut h = FingerprintHit::new("text.decoder.nexus", "text", 0.95)
        .role("llm")
        .task("text-generation")
        .prop("vocab_size", Some(emb[0]))
        .prop("hidden_width", Some(emb[1]))
        .prop("layers", layer_count(f, "layers."))
        .saw(format!(
            "verified NEXUS manifest: {kind}, token_embd.weight {}",
            dims(emb)
        ));
    if let Some(a) = f.metadata.get("general.architecture") {
        let a = a.to_ascii_lowercase();
        if !a.is_empty()
            && a.len() <= 64
            && a.bytes()
                .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_' || c == b'.')
        {
            h = h.arch(&a);
        }
    }
    Some(h)
}

/// Transformers-style decoder with a language-model head. Fixture: `tinyllama-1.1b-chat`.
///
/// A decoder with tied embeddings (`tie_word_embeddings: true`: SmolLM2, Qwen2.5-0.5B,
/// Llama-3.2-1B and 3B, Gemma) stores no `lm_head.weight`. Real-run finding RRB-W2-01:
/// requiring the head made the real SmolLM2-135M file come out `arch:unknown`. Without a
/// head the hit needs three more structural facts (the final norm, the MLP down
/// projection and the attention output projection) and carries a lower confidence, so a
/// stray `model.layers.0.self_attn.q_proj` in a non-decoder is not enough.
fn transformers_decoder(f: &Facts) -> Option<FingerprintHit> {
    let emb = shape_of(f, "model.embed_tokens.weight", 2)?;
    shape_of(f, "model.layers.0.self_attn.q_proj.weight", 2)?;
    let head = shape_of(f, "lm_head.weight", 2);
    if head.is_none() {
        // SECURITY: stricter evidence when the head is absent, so a wrong "llm"
        // claim stays hard to cause with a crafted header (CWE-345).
        shape_of(f, "model.norm.weight", 1)?;
        shape_of(f, "model.layers.0.mlp.down_proj.weight", 2)?;
        shape_of(f, "model.layers.0.self_attn.o_proj.weight", 2)?;
    }
    let confidence = if head.is_some() { 0.95 } else { 0.9 };
    let mut hit = FingerprintHit::new("text.decoder.transformers", "text", confidence)
        .role("llm")
        .task("text-generation")
        .prop("vocab_size", Some(emb[0]))
        .prop("hidden_width", Some(emb[1]))
        .prop("layers", layer_count(f, "model.layers."))
        .saw(format!("model.embed_tokens.weight {}", dims(emb)));
    hit = match head {
        Some(head) => hit.saw(format!(
            "model.layers.N.self_attn.q_proj.weight and lm_head.weight {}",
            dims(head)
        )),
        None => hit.saw(
            "model.layers.N.self_attn.q_proj.weight, model.norm.weight and no lm_head.weight (tied embeddings)"
                .to_string(),
        ),
    };
    Some(hit)
}

/// State-space language model (Mamba). Fixture: `mamba-130m`.
fn mamba(f: &Facts) -> Option<FingerprintHit> {
    let (p, _) = find_suffix(f, "layers.0.mixer.A_log")?;
    for part in [
        "in_proj.weight",
        "conv1d.weight",
        "dt_proj.weight",
        "x_proj.weight",
    ] {
        get(f, &format!("{p}layers.0.mixer.{part}"))?;
    }
    let emb = shape_of(f, &format!("{p}embeddings.weight"), 2);
    let mut h = FingerprintHit::new("text.ssm.mamba", "text", 0.9)
        .role("llm")
        .task("text-generation")
        .arch("mamba")
        .prop("layers", layer_count(f, &format!("{p}layers.")))
        .saw("mixer.A_log, in_proj, conv1d, dt_proj and x_proj in each layer");
    if let Some(e) = emb {
        h = h
            .prop("vocab_size", Some(e[0]))
            .prop("hidden_width", Some(e[1]));
    }
    Some(h)
}

/// BERT-style encoder; the head decides the role. Fixtures: `all-minilm-l6-v2`
/// (no head), `bge-reranker-base` (one-output classifier), `bert-base-uncased`
/// (masked-language head).
fn encoder(f: &Facts) -> Option<FingerprintHit> {
    let (p, _) = find_suffix(f, "encoder.layer.0.attention.self.query.weight")?;
    let emb_key = format!("{p}embeddings.word_embeddings.weight");
    let emb = shape_of(f, &emb_key, 2)?;
    let classifier = shape_of(f, "classifier.out_proj.weight", 2)
        .or_else(|| shape_of(f, "classifier.weight", 2));
    let mut h = FingerprintHit::new("text.encoder", "text", 0.8)
        .prop("vocab_size", Some(emb[0]))
        .prop("hidden_width", Some(emb[1]))
        .prop("layers", layer_count(f, &format!("{p}encoder.layer.")))
        .saw(format!(
            "{emb_key} {} and encoder.layer.N.attention.self.query.weight",
            dims(emb)
        ));
    if let Some(c) = classifier {
        h = h.prop("label_count", Some(c[0]));
        if c[0] == 1 {
            h.id = "text.encoder.reranker".into();
            h = h
                .role("reranker")
                .task("text-ranking")
                // A one-output sequence classifier is also a text classifier by
                // structure; the Hub labels such cross-encoders that way.
                .task("text-classification")
                .saw("classifier with exactly one output");
            h.features.push("rerank".into());
        } else {
            h.id = "text.encoder.classifier".into();
            h = h
                .role("classifier")
                .task("text-classification")
                .saw(format!("classifier with {} outputs", c[0]));
        }
    } else if any_prefix(f, "cls.predictions.") {
        h.id = "text.encoder.masked-lm".into();
        h = h
            .task("fill-mask")
            .saw("masked-language head cls.predictions.*");
    } else {
        // No head in the tensors: an encoder used for embeddings (lower confidence;
        // a pooling configuration next to it would confirm it, page 04 section 5.1).
        h.id = "text.encoder.embedder".into();
        h.confidence = 0.6;
        h = h
            .role("embedder")
            .task("feature-extraction")
            // Embeddings compared by cosine are what sentence similarity is (page 03 9.2).
            .task("sentence-similarity")
            .saw("no task head");
        h.features.push("embedding".into());
    }
    Some(h)
}

/// Whisper-style speech recogniser. Fixture: `whisper-tiny`.
fn whisper(f: &Facts) -> Option<FingerprintHit> {
    let c1 = shape_of(f, "model.encoder.conv1.weight", 3)?;
    shape_of(f, "model.encoder.conv2.weight", 3)?;
    let emb = shape_of(f, "model.decoder.embed_tokens.weight", 2)?;
    let mut h = FingerprintHit::new("speech.asr.whisper", "speech", 0.95)
        .role("asr")
        .task("automatic-speech-recognition")
        .arch("whisper")
        .prop("mel_bins", Some(c1[1]))
        .prop("hidden_width", Some(c1[0]))
        .prop("vocab_size", Some(emb[0]))
        .saw(format!(
            "model.encoder.conv1.weight {} over mel bins",
            dims(c1)
        ))
        .saw(format!("model.decoder.embed_tokens.weight {}", dims(emb)));
    // Page 04 section 5.4: 51864 is English-only; 51865 or more is multilingual.
    if emb[0] >= 51_865 {
        h.features.push("multilingual".into());
        h = h.saw("vocabulary of 51865 or more: multilingual");
    }
    Some(h)
}

/// Contrastive image-text model (CLIP). Fixture: `clip-vit-large-patch14`.
fn clip(f: &Facts) -> Option<FingerprintHit> {
    shape_of(f, "vision_model.embeddings.patch_embedding.weight", 4)?;
    let tok = shape_of(f, "text_model.embeddings.token_embedding.weight", 2)?;
    let proj = shape_of(f, "visual_projection.weight", 2)?;
    get(f, "logit_scale")?;
    Some(
        FingerprintHit::new("vision.clip.contrastive", "vision", 0.95)
            .role("vision-encoder")
            .role("text-encoder")
            .task("zero-shot-image-classification")
            .arch("clip")
            .prop("output_width", Some(proj[0]))
            .prop("vocab_size", Some(tok[0]))
            .saw("vision tower, text tower, visual_projection and logit_scale"),
    )
}

/// CLIP text encoder on its own or inside a checkpoint. Fixtures:
/// `sd15-text-encoder`, `sd15-single-file`.
fn clip_text(f: &Facts) -> Option<FingerprintHit> {
    let (p, k) = find_suffix(f, "text_model.embeddings.token_embedding.weight")?;
    let tok = shape_of(f, k, 2)?;
    get(
        f,
        &format!("{p}text_model.encoder.layers.0.self_attn.q_proj.weight"),
    )?;
    // A full CLIP model is the contrastive fingerprint, not a bare text encoder.
    if any_prefix(f, &format!("{p}vision_model.")) {
        return None;
    }
    Some(
        FingerprintHit::new("text.encoder.clip-text", "image", 0.9)
            .role("text-encoder")
            .arch("clip")
            .prop("output_width", Some(tok[1]))
            .prop("vocab_size", Some(tok[0]))
            .prop(
                "layers",
                layer_count(f, &format!("{p}text_model.encoder.layers.")),
            )
            .saw(format!("{k} {} without a vision tower", dims(tok))),
    )
}

fn base_from_cross_attention(w: u64) -> Option<&'static str> {
    // Page 04 section 5.3: the cross-attention width names the text encoder it expects.
    match w {
        768 => Some("base:sd1.5"),
        1024 => Some("base:sd2.1"),
        2048 => Some("base:sdxl"),
        _ => None,
    }
}

/// UNet denoiser, Diffusers or original layout. Fixtures: `sd15-unet`,
/// `sdxl-lightning-4step-unet`, `sd15-single-file`.
fn unet(f: &Facts) -> Option<FingerprintHit> {
    let (conv_in, layout) = if let Some(s) = shape_of(f, "conv_in.weight", 4) {
        // A ControlNet also has conv_in and down blocks, but no up blocks.
        if !any_prefix(f, "up_blocks.") || any_prefix(f, "controlnet_cond_embedding.") {
            return None;
        }
        (s, "Diffusers")
    } else {
        let s = shape_of(f, "model.diffusion_model.input_blocks.0.0.weight", 4)?;
        if !any_prefix(f, "model.diffusion_model.output_blocks.") {
            return None;
        }
        (s, "original")
    };
    if !any_contains(f, "attn2.to_k.weight") {
        return None;
    }
    let xattn = agreed_dim(f, "attn2.to_k.weight", 2, 1);
    let mut h = FingerprintHit::new("image.denoiser.unet", "image", 0.95)
        .role("denoiser-unet")
        .task("text-to-image")
        .arch("unet-ldm")
        .prop("input_channels", Some(conv_in[1]))
        .prop("cross_attention_width", xattn)
        .saw(format!(
            "{layout} UNet: first convolution {}",
            dims(conv_in)
        ));
    if let Some(w) = xattn {
        h = h.saw(format!("every attn2.to_k has width {w}"));
        h.base = base_from_cross_attention(w).map(str::to_string);
    }
    if conv_in[1] == 9 {
        h.features.push("inpaint-native".into());
        h = h.saw("9 input channels: 4 latent plus 5 for inpainting");
    }
    Some(h)
}

/// Autoencoder (VAE). Fixtures: `sd15-vae`, `sd15-single-file`.
fn vae(f: &Facts) -> Option<FingerprintHit> {
    let (p, k) = find_suffix(f, "decoder.conv_in.weight")?;
    if !(p.is_empty() || p == "first_stage_model." || p == "vae.") {
        return None;
    }
    let dec = shape_of(f, k, 4)?;
    shape_of(f, &format!("{p}encoder.conv_in.weight"), 4)?;
    Some(
        FingerprintHit::new("image.vae", "image", 0.9)
            .role("vae")
            .prop("latent_channels", Some(dec[1]))
            .saw(format!("{k} {} and an encoder half", dims(dec))),
    )
}

/// ControlNet, Diffusers or original layout. Fixture: `controlnet-sd15-canny`.
fn controlnet(f: &Facts) -> Option<FingerprintHit> {
    let hint = if let Some(s) = shape_of(f, "controlnet_cond_embedding.conv_in.weight", 4) {
        get(f, "controlnet_down_blocks.0.weight")?;
        s
    } else {
        let (p, k) = find_suffix(f, "input_hint_block.0.weight")?;
        get(f, &format!("{p}zero_convs.0.0.weight"))?;
        shape_of(f, k, 4)?
    };
    let xattn = agreed_dim(f, "attn2.to_k.weight", 2, 1);
    let mut h = FingerprintHit::new("image.controlnet", "image", 0.9)
        .role("controlnet")
        .prop("hint_channels", Some(hint[1]))
        .prop("cross_attention_width", xattn)
        .saw(format!("hint convolution {}", dims(hint)));
    if let Some(w) = xattn {
        h.base = base_from_cross_attention(w).map(str::to_string);
    }
    Some(h)
}

/// Low-rank adapters: kohya, PEFT and Diffusers layouts. Fixtures:
/// `sdxl-lightning-4step-lora`, `peft-tiny-bert-lora`.
fn lora(f: &Facts) -> Option<FingerprintHit> {
    let layouts = [
        (".lora_down.weight", ".lora_up.weight", "kohya"),
        (".lora_A.weight", ".lora_B.weight", "PEFT"),
        (".lora.down.weight", ".lora.up.weight", "Diffusers"),
    ];
    for (down, up, name) in layouts {
        let Some(k) = names(f).find(|k| k.ends_with(down)) else {
            continue;
        };
        let pair = format!("{}{up}", k.strip_suffix(down).unwrap_or_default());
        get(f, &pair)?;
        let rank = get(f, k).and_then(|t| t.shape.first().copied());
        let target = if k.starts_with("lora_unet_") {
            "image denoiser"
        } else if k.starts_with("lora_te") {
            "text encoder"
        } else {
            "named modules"
        };
        return Some(
            FingerprintHit::new("adapter.lora", "adapter", 0.9)
                .role("lora")
                .prop("rank", rank)
                .saw(format!(
                    "{name} layout: {down} with matching {up}, targets the {target}"
                )),
        );
    }
    None
}

/// Every fingerprint, in id order of evaluation.
/// Textual inversion: one or two tiny embedding tensors (page 04, section
/// 5.3). Table-confirmed at a pinned commit — AUTOMATIC1111/stable-diffusion-webui
/// `modules/textual_inversion/textual_inversion.py` (master
/// `82a973c04367123ae98bd9abdf80d9eda9b910e2`) loads `.safetensors` embeddings
/// as one data entry keyed by the token with shape `[rows, width]` — tiny,
/// here at most 128 rows and 4096 columns; see
/// `docs/qa/unx-det03-table-confirmations.md`. Real-file fixture still to be
/// generated (`UNX-DET-03`).
fn textual_inversion(f: &Facts) -> Option<FingerprintHit> {
    if f.tensors.is_empty() || f.tensors.len() > 2 {
        return None;
    }
    let mut width = None;
    let mut rows = None;
    for (k, t) in f.tensors.iter().take(MAX_SCANNED) {
        // Adapter keys are refused: a two-tensor LoRA is not an embedding.
        if k.contains("lora_") || k.contains("hada_") || k.contains("lokr_") {
            return None;
        }
        if t.shape.len() > 2 {
            return None;
        }
        if let Some(&r) = t.shape.first() {
            if r > 128 {
                return None;
            }
            if t.shape.len() == 2 {
                let w = t.shape[1];
                if w == 0 || w > 4096 {
                    return None;
                }
                match width {
                    None => width = Some(w),
                    // SECURITY: disagreeing widths give no measurement (fail closed).
                    Some(x) if x != w => return None,
                    _ => {}
                }
                rows = Some(r);
            }
        }
    }
    let width = width?;
    Some(
        FingerprintHit::new("image.textual-inversion", "image", 0.8)
            .role("textual-inversion")
            .prop("embedding_width", Some(width))
            .prop("tokens", rows)
            .saw(format!(
                "{} tiny embedding tensor(s), width {width}",
                f.tensors.len()
            )),
    )
}

/// Residual-dense upscaler layouts (page 04, section 5.3). Table-confirmed at
/// a pinned commit — xinntao/ESRGAN `RRDBNet_arch.py` (master): `RRDB_trunk.N.RDB1..3.conv1..5`
/// plus `upconv1`/`upconv2`; the legacy checkpoint layout carries the same
/// blocks under `model.N.sub.M.` (the repository's `transer_RRDB_models.py`
/// converts between the two). Attention upscalers are not covered yet.
/// Real-file fixture still to be generated (`UNX-DET-03`).
fn upscaler(f: &Facts) -> Option<FingerprintHit> {
    let mut groups: BTreeSet<&str> = BTreeSet::new();
    let mut rdb_keys = 0usize;
    let mut upconvs = 0u64;
    for k in names(f) {
        if k.starts_with("upconv") && k.ends_with(".weight") {
            upconvs += 1;
            continue;
        }
        if !(k.starts_with("model.") || k.starts_with("RRDB_trunk.")) {
            continue;
        }
        if let Some(idx) = k.find(".RDB") {
            if k[idx..].contains(".conv") && k.ends_with(".weight") {
                groups.insert(&k[..idx]);
                rdb_keys += 1;
            }
        }
    }
    // SECURITY: fail closed — a stray RDB name is not an upscaler; require at
    // least four residual-dense groups and at least twelve of their convolutions.
    if groups.len() < 4 || rdb_keys < 12 {
        return None;
    }
    let scale = match upconvs {
        0 => None,
        1..=3 => Some(2u64.pow(upconvs as u32)),
        _ => None,
    };
    Some(
        FingerprintHit::new("image.upscaler", "image", 0.85)
            .role("upscaler")
            .prop("rdb_blocks", Some(groups.len() as u64))
            .prop("upscale_factor", scale)
            .saw(format!(
                "residual-dense layout: {} RDB groups, {rdb_keys} RDB keys, {upconvs} upconv layers",
                groups.len()
            )),
    )
}

/// HiFi-GAN-style vocoder: upsampling stacks from mel to waveform (page 04,
/// section 5.4). Table-confirmed at pinned commits — jik876/hifi-gan
/// `models.py` (master `4769534d45265d52a904b850da5a622601885777`): `conv_pre`,
/// `ups`, `resblocks`, `conv_post`; the `vocoder.` prefixes are the LTX Audio
/// form ComfyUI detects in `comfy/sd.py` (master
/// `7c78b5641ab2d6cb7f7766a183a8a43a59de0a8b`). Real-file fixture since
/// 2026-12-08: `vocoder-bigvgan-ups` (BigVGAN in the original layout, MIT).
fn vocoder(f: &Facts) -> Option<FingerprintHit> {
    for p in ["", "vocoder.", "vocoder.vocoder."] {
        let Some(pre) = shape_of(f, &format!("{p}conv_pre.weight"), 3) else {
            continue;
        };
        if shape_of(f, &format!("{p}conv_post.weight"), 3).is_none() {
            continue;
        }
        let (Some(ups), Some(res)) = (
            layer_count(f, &format!("{p}ups.")),
            layer_count(f, &format!("{p}resblocks.")),
        ) else {
            continue;
        };
        if pre[1] > 1024 {
            continue;
        }
        return Some(
            FingerprintHit::new("speech.vocoder", "speech", 0.85)
                .role("vocoder")
                .prop("mel_bins", Some(pre[1]))
                .prop("upsample_stages", Some(ups))
                .saw(format!(
                    "{p}conv_pre.weight {} with {ups} upsampling and {res} resblock layer(s)",
                    dims(pre)
                )),
        );
    }
    None
}

/// Neural audio codec: encoder, residual vector quantiser and decoder (page 04,
/// section 5.4). Table-confirmed at pinned commits — facebookresearch/encodec
/// (main `0e2d0aed29362c8e8f52494baf3e6f99056b214f`): the SEANet encoder and
/// decoder are `nn.Sequential` under `encoder.model.` / `decoder.model.` and
/// the RVQ codebooks sit under `quantizer.{vq.}layers.*._codebook.embed`;
/// descriptinc/descript-audio-codec (main
/// `c7cfc5d2647e26471dc394f95846a0830e7bec34`): `encoder.block.` /
/// `decoder.block.` stacks with `quantizer.codebook` tables; the Transformers
/// port of DAC keeps the blocks and names the RVQ `quantizer.quantizers.*.codebook`.
/// Real-file fixture since 2026-12-08: `audio-codec-dac-16khz` (`UNX-DET-03`).
fn audio_codec(f: &Facts) -> Option<FingerprintHit> {
    let enc = any_prefix(f, "encoder.model.") || any_prefix(f, "encoder.block.");
    let dec = any_prefix(f, "decoder.model.") || any_prefix(f, "decoder.block.");
    let quant = any_prefix(f, "quantizer.layers.")
        || any_prefix(f, "quantizer.vq.layers.")
        || any_prefix(f, "quantizer.quantizers.")
        || any_prefix(f, "quantizer.codebook");
    if !(enc && dec && quant) {
        return None;
    }
    // The codebook table must be a real rank-2 embedding table (fail closed).
    let codebooks = names(f)
        .filter(|k| {
            (k.starts_with("quantizer.layers.")
                || k.starts_with("quantizer.vq.layers.")
                || k.starts_with("quantizer.quantizers.")
                || k.starts_with("quantizer.codebook"))
                && (k.ends_with(".embed") || k.ends_with(".weight"))
        })
        .filter(|k| get(f, k).is_some_and(|t| t.shape.len() == 2))
        .count() as u64;
    if codebooks == 0 {
        return None;
    }
    Some(
        FingerprintHit::new("speech.audio-codec", "speech", 0.85)
            .role("audio-codec")
            .prop("quantiser_layers", Some(codebooks))
            .saw(format!(
                "encoder and decoder stacks with {codebooks} codebook table(s)"
            )),
    )
}

const ALL: [fn(&Facts) -> Option<FingerprintHit>; 16] = [
    gguf_decoder,
    nexus_decoder,
    transformers_decoder,
    mamba,
    encoder,
    whisper,
    clip,
    clip_text,
    unet,
    vae,
    controlnet,
    lora,
    textual_inversion,
    upscaler,
    vocoder,
    audio_codec,
];

/// Runs every fingerprint. A single file that holds a denoiser together with an
/// autoencoder or text encoder also gets `bundle.checkpoint`.
pub fn fingerprint(f: &Facts) -> Vec<FingerprintHit> {
    let mut hits: Vec<FingerprintHit> = ALL.iter().filter_map(|fp| fp(f)).collect();
    let has = |id: &str| hits.iter().any(|h| h.id == id);
    if has("image.denoiser.unet") && (has("image.vae") || has("text.encoder.clip-text")) {
        let parts: Vec<String> = hits.iter().map(|h| h.id.clone()).collect();
        hits.push(
            FingerprintHit::new("bundle.checkpoint", "image", 0.9)
                .role("checkpoint-bundle")
                .saw(format!("one file holds {}", parts.join(", "))),
        );
    }
    hits
}

/// A compatibility-checker part for one component: roles, measured properties
/// and base group from the hits. Properties that two hits measure differently are
/// left out (fail closed).
pub fn to_part(component: &str, hits: &[FingerprintHit]) -> Part {
    let mut props: BTreeMap<String, PropValue> = BTreeMap::new();
    let mut conflict = BTreeSet::new();
    let mut roles = Vec::new();
    let mut bases = BTreeSet::new();
    for h in hits {
        for r in &h.roles {
            if !roles.contains(r) {
                roles.push(r.clone());
            }
        }
        if let Some(b) = &h.base {
            bases.insert(b.clone());
        }
        for (k, v) in &h.props {
            match props.get(k) {
                Some(PropValue::Num(x)) if x != v => {
                    conflict.insert(k.clone());
                }
                _ => {
                    props.insert(k.clone(), PropValue::Num(*v));
                }
            }
        }
    }
    for k in conflict {
        props.remove(&k);
    }
    Part {
        component: component.into(),
        roles,
        props,
        base_group: (bases.len() == 1).then(|| bases.into_iter().next().unwrap_or_default()),
        languages: Vec::new(),
        lineage: Vec::new(),
    }
}

/// The hits as a rule outcome, so [`crate::record::build_record`] can use them.
/// Trust is `derived` (structure), or `guessed` when unrelated families fire.
pub fn as_rule_outcome(hits: &[FingerprintHit]) -> RuleOutcome {
    let mut rule_hits = Vec::new();
    for h in hits {
        let mut emit = Vec::new();
        let mut push = |layer: &str, value: &str| {
            emit.push(Emit {
                layer: layer.into(),
                value: value.into(),
            })
        };
        for r in &h.roles {
            push("role", r);
        }
        for t in &h.tasks {
            push("task", t);
        }
        for x in &h.features {
            push("feature", x);
        }
        if let Some(a) = &h.arch {
            push("arch", a);
        }
        if let Some(b) = &h.base {
            push("base", b);
        }
        rule_hits.push(RuleHit {
            rule_id: format!("fp.{}", h.id),
            family: h.family.clone(),
            explain: h.evidence.join("; "),
            confidence: h.confidence,
            emit,
            evidence: h.evidence.clone(),
            metadata_only: false,
        });
    }
    // Adapters and bundles sit beside the family they belong to.
    let families: BTreeSet<&str> = rule_hits
        .iter()
        .map(|h| h.family.as_str())
        .filter(|f| *f != "adapter")
        .collect();
    let polyglot = families.len() >= 2;
    let trust = if polyglot {
        Trust::Guessed
    } else {
        Trust::Derived
    };
    let mut by_layer: BTreeMap<String, (f64, String, String, BTreeSet<String>)> = BTreeMap::new();
    for h in &rule_hits {
        for e in &h.emit {
            if !matches!(e.layer.as_str(), "arch" | "base") {
                continue;
            }
            let entry = by_layer.entry(e.layer.clone()).or_insert((
                h.confidence,
                h.rule_id.clone(),
                e.value.clone(),
                BTreeSet::new(),
            ));
            if h.confidence > entry.0 {
                let old = std::mem::replace(&mut entry.2, e.value.clone());
                entry.3.insert(old);
                entry.0 = h.confidence;
                entry.1 = h.rule_id.clone();
            } else if e.value != entry.2 {
                entry.3.insert(e.value.clone());
            }
        }
    }
    let mut tags: Vec<ChosenTag> = by_layer
        .into_iter()
        .map(|(layer, (confidence, rule_id, value, alt))| ChosenTag {
            layer,
            alternatives: alt.into_iter().filter(|a| a != &value).collect(),
            value,
            trust,
            confidence,
            rule_id,
        })
        .collect();
    if tags.is_empty() && !rule_hits.is_empty() {
        // The writer reads the outcome's trust from its first tag.
        tags.push(ChosenTag {
            layer: "trust".into(),
            value: "structure".into(),
            trust,
            confidence: 1.0,
            rule_id: rule_hits[0].rule_id.clone(),
            alternatives: Vec::new(),
        });
    }
    RuleOutcome {
        pack_id: "builtin-fingerprints".into(),
        pack_version: format!("fingerprints-{FINGERPRINT_VERSION}"),
        pack_sha256: fingerprint_sha256().to_string(),
        tags,
        hits: rule_hits,
        polyglot,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn facts(entries: &[(&str, &[u64])]) -> Facts {
        let mut f = Facts::default();
        for (k, s) in entries {
            f.tensors.insert(
                k.to_string(),
                TensorFact {
                    dtype: "F16".into(),
                    shape: s.to_vec(),
                },
            );
        }
        f
    }

    #[test]
    fn disagreeing_layers_give_no_measurement() {
        let f = facts(&[
            ("conv_in.weight", &[320, 4, 3, 3]),
            ("up_blocks.0.x", &[1]),
            ("down_blocks.0.attn2.to_k.weight", &[320, 768]),
            ("up_blocks.0.attn2.to_k.weight", &[320, 1024]),
        ]);
        let h = unet(&f).unwrap();
        assert!(!h.props.contains_key("cross_attention_width"));
        assert!(h.base.is_none());
    }

    /// RRB-W2-01: a real tied-embedding decoder (SmolLM2-135M) has no `lm_head.weight`.
    #[test]
    fn tied_embedding_decoder_is_found_without_a_head() {
        let tied = facts(&[
            ("model.embed_tokens.weight", &[49152, 576]),
            ("model.layers.0.self_attn.q_proj.weight", &[576, 576]),
            ("model.layers.0.self_attn.o_proj.weight", &[576, 576]),
            ("model.layers.0.mlp.down_proj.weight", &[576, 1536]),
            ("model.norm.weight", &[576]),
        ]);
        let h = transformers_decoder(&tied).expect("tied decoder");
        assert!(h.confidence < 0.95, "lower confidence than with a head");
        // SECURITY: the thin evidence (an embedding and one projection, no norm,
        // no MLP) must not be enough to claim an LLM when the head is absent.
        let thin = facts(&[
            ("model.embed_tokens.weight", &[49152, 576]),
            ("model.layers.0.self_attn.q_proj.weight", &[576, 576]),
        ]);
        assert!(transformers_decoder(&thin).is_none());
    }

    #[test]
    fn wrong_rank_does_not_fire() {
        let f = facts(&[
            ("model.encoder.conv1.weight", &[384, 80]),
            ("model.encoder.conv2.weight", &[384, 384, 3]),
            ("model.decoder.embed_tokens.weight", &[51865, 384]),
        ]);
        assert!(whisper(&f).is_none());
    }

    #[test]
    fn huge_hostile_tables_finish() {
        let mut f = Facts::default();
        for i in 0..50_000 {
            f.tensors.insert(
                format!("{}{i}.lora_down.weight", "a".repeat(200)),
                TensorFact {
                    dtype: "F16".into(),
                    shape: vec![1],
                },
            );
        }
        let start = std::time::Instant::now();
        let _ = fingerprint(&f);
        assert!(start.elapsed() < std::time::Duration::from_secs(5));
    }

    #[test]
    fn conflicting_props_are_dropped_from_parts() {
        let mut a = FingerprintHit::new("x", "image", 0.9)
            .role("vae")
            .prop("latent_channels", Some(4));
        let b = FingerprintHit::new("y", "image", 0.9).prop("latent_channels", Some(16));
        a.base = Some("base:sd1.5".into());
        let p = to_part(&format!("sha256:{}", "a".repeat(64)), &[a, b]);
        assert!(p.props.is_empty());
        assert_eq!(p.base_group.as_deref(), Some("base:sd1.5"));
    }

    #[test]
    fn digest_is_stable_hex() {
        assert_eq!(fingerprint_sha256().len(), 64);
    }
}
