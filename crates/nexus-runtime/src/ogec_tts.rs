// =============================================================================
// File: crates/nexus-runtime/src/ogec_tts.rs
// Purpose: OGEC-6 of docs/roadmap/OMNIMODAL-GENERATIVE-CORTEX-PLAN.md: a native
//          text-to-speech engine that runs inside NEXUS (no external worker)
//          and hands out audio while later frames are still being generated.
//          Model: Parler-TTS tiny v1 (Apache-2.0): a flan-t5-small description
//          encoder, a 14-layer decoder over 9 DAC codebooks with a one-step
//          delay per codebook, and the DAC 44.1 kHz codec (512 samples per
//          frame, about 86 frames per second).
// Inputs:  the text to speak, a short voice description ("A calm female
//          speaker..."), a seed, a temperature, a `StreamPlan`, and a folder
//          `<models>/parler-tts-tiny/` (config.json, model.safetensors,
//          tokenizer.json) installed with
//          `fetch_models.py fetch parler-tts-tiny` (hash-pinned).
// Outputs: `AudioChunk`s of 44.1 kHz mono 16-bit PCM (the same envelope type
//          as the MusicGen stream, so `ogec_output.rs` carries both), and a
//          `StreamReport`.
// Trust boundary: the text, description and numbers come from the caller (a
//          route must run the content gate on the text and the description
//          BEFORE calling this module: rule OGEC-SR-1). Weights come from a
//          folder the user installed.
// Security controls:
//   - CWE-400 / NIST SC-5: text at most `MAX_TEXT_CHARS`, description at most
//     `MAX_DESCRIPTION_CHARS`, token counts capped, generation capped at
//     `MAX_SECONDS` of audio; weights read through a size cap; `StreamPlan`
//     validated; the caller holds the engine behind a mutex (one run at a time).
//   - CWE-20: every number is range-checked before any tensor is built.
//   - CWE-502: safetensors only, read into memory (no pickle, no mmap).
//   - CWE-532: nothing here logs the text or the description.
//   - Cancel: `on_chunk` returning false stops before the next decoder step
//     (OGEC-SR-4), so a client that leaves frees the engine. A shared cancel
//     flag (`set_cancel_flag`, OGEC-5 barge-in) is also checked before every
//     decoder step, so a cancel between chunks stops within one step (about
//     60 ms on CPU) instead of one chunk.
// Dependencies: candle-core, candle-nn, candle-transformers 0.11.1 (parler_tts,
//          dac, t5; already pinned in the workspace), tokenizers. No new crates.
// =============================================================================

use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use candle_core::{DType, Device, IndexOp, Module, Tensor};
use candle_nn::{
    embedding, layer_norm, linear_b, Activation, Embedding, LayerNorm, Linear, VarBuilder,
};
use candle_transformers::generation::{LogitsProcessor, Sampling};
use candle_transformers::models::{dac, parler_tts, t5};
use tokenizers::Tokenizer;

use crate::audio_musicgen_candle::{AudioChunk, StreamPlan, StreamReport};

/// Output sample rate of the DAC codec.
pub const SAMPLE_RATE: u32 = 44_100;
/// Samples per codec frame (DAC strides 8*8*4*2).
pub const SAMPLES_PER_FRAME: usize = 512;
/// Longest speech one request may produce.
pub const MAX_SECONDS: f64 = 30.0;
/// Longest text to speak.
pub const MAX_TEXT_CHARS: usize = 600;
/// Longest voice description.
pub const MAX_DESCRIPTION_CHARS: usize = 300;
/// Token caps after tokenising (the T5 tokenizer is roughly 1 token per 4 chars).
const MAX_TEXT_TOKENS: usize = 256;
const MAX_DESCRIPTION_TOKENS: usize = 128;
/// Weights file size cap (the tiny model is about 1 GB in f32).
const MAX_WEIGHTS_BYTES: u64 = 2 * 1024 * 1024 * 1024;
/// Config file size cap.
const MAX_CONFIG_BYTES: u64 = 1024 * 1024;
/// Top-k used when sampling (the model's own generation default is 50).
const TOP_K: usize = 50;

/// The default voice when the caller gives none.
pub const DEFAULT_DESCRIPTION: &str =
    "A female speaker delivers a slightly expressive and animated speech with a moderate speed and pitch. The recording is of very high quality, with the speaker's voice sounding clear and very close up.";

fn e2s(e: impl std::fmt::Display) -> String {
    e.to_string()
}

/// True when `dir` has the files this engine reads.
pub fn is_parler_folder(dir: &Path) -> bool {
    ["config.json", "model.safetensors", "tokenizer.json"]
        .iter()
        .all(|f| dir.join(f).is_file())
}

/// Finds `<models>/parler-tts-tiny` (or `<models>/speech/parler-tts-tiny`).
pub fn find_parler_dir(models_dir: &Path) -> Option<std::path::PathBuf> {
    [
        models_dir.join("parler-tts-tiny"),
        models_dir.join("speech").join("parler-tts-tiny"),
    ]
    .into_iter()
    .find(|d| is_parler_folder(d))
}

fn read_capped(path: &Path, cap: u64) -> Result<Vec<u8>, String> {
    let meta = std::fs::metadata(path).map_err(|_| "model-file-missing".to_string())?;
    // SECURITY: CWE-400 - refuse oversized files before reading them.
    if meta.len() > cap {
        return Err("model-file-too-large".into());
    }
    std::fs::read(path).map_err(|_| "model-file-unreadable".to_string())
}

/// Number of frames every codebook has produced: frame `f` can be decoded
/// once each codebook holds at least `f + 1` tokens.
pub fn complete_frames(per_codebook: &[Vec<u32>]) -> usize {
    per_codebook.iter().map(|v| v.len()).min().unwrap_or(0)
}

/// Causal mask for `q_len` new positions over `kv_len` cached ones (the
/// same rule as candle's private helper: a query may see every key up to
/// its own position).
fn causal_mask(q_len: usize, kv_len: usize, device: &Device) -> candle_core::Result<Tensor> {
    let mask: Vec<f32> = (0..q_len)
        .flat_map(|i| {
            (0..kv_len).map(move |j| {
                if i + kv_len < j + q_len {
                    f32::NEG_INFINITY
                } else {
                    0.0
                }
            })
        })
        .collect();
    Tensor::from_slice(&mask, (q_len, kv_len), device)
}

/// Weight precision of the decoder's linear layers (OGEC-6b).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Precision {
    /// f32 as shipped: bit-identical to candle's own generate.
    F32,
    /// 8-bit blocks (GGML Q8_0) for the decoder's linear layers only; the
    /// text encoder, embeddings and the codec stay f32. Each decoder step
    /// reads about a quarter of the bytes (the step is memory-bound on CPU).
    Q8,
}

/// A linear layer without bias, f32 or quantised.
enum Lin {
    F32(Linear),
    Q(candle_core::quantized::QMatMul),
}

impl Lin {
    fn load(i: usize, o: usize, vb: VarBuilder, p: Precision) -> candle_core::Result<Self> {
        let l = linear_b(i, o, false, vb)?;
        match p {
            Precision::F32 => Ok(Self::F32(l)),
            Precision::Q8 => {
                use candle_core::quantized::{GgmlDType, QMatMul, QTensor};
                // Q8_0 needs rows that are a multiple of 32 values; otherwise stay f32.
                if !i.is_multiple_of(32) {
                    return Ok(Self::F32(l));
                }
                let q = QTensor::quantize(l.weight(), GgmlDType::Q8_0)?;
                Ok(Self::Q(QMatMul::from_qtensor(q)?))
            }
        }
    }
}

impl Module for Lin {
    fn forward(&self, x: &Tensor) -> candle_core::Result<Tensor> {
        match self {
            Self::F32(l) => l.forward(x),
            Self::Q(q) => q.forward(x),
        }
    }
}

/// One decoder attention block's weights (no biases, as in Parler-TTS).
struct Attn {
    q: Lin,
    k: Lin,
    v: Lin,
    o: Lin,
}

impl Attn {
    fn load(h: usize, vb: VarBuilder, p: Precision) -> candle_core::Result<Self> {
        Ok(Self {
            q: Lin::load(h, h, vb.pp("q_proj"), p)?,
            k: Lin::load(h, h, vb.pp("k_proj"), p)?,
            v: Lin::load(h, h, vb.pp("v_proj"), p)?,
            o: Lin::load(h, h, vb.pp("out_proj"), p)?,
        })
    }
}

struct Layer {
    sa: Attn,
    sa_ln: LayerNorm,
    ca: Attn,
    ca_ln: LayerNorm,
    fc1: Lin,
    fc2: Lin,
    ln: LayerNorm,
}

/// The Parler-TTS decoder, written here so that the cross-attention keys and
/// values over the description are computed ONCE per request instead of at
/// every step (candle 0.11.1's decoder recomputes them each step, which was
/// about 10x the useful work per step for this model: OGEC-6b). Same weights,
/// same operations, same order otherwise, so the logits match candle's.
struct FastDecoder {
    embed: Vec<Embedding>,
    positions: Tensor,
    layers: Vec<Layer>,
    final_ln: LayerNorm,
    heads_out: Vec<Lin>,
    act: Activation,
    heads: usize,
    hidden: usize,
    /// Per layer: self-attention keys and values so far (1, heads, t, d).
    self_kv: Vec<Option<(Tensor, Tensor)>>,
    /// Per layer: cross-attention keys and values over the description.
    cross_kv: Vec<(Tensor, Tensor)>,
}

impl FastDecoder {
    fn load(
        cfg: &parler_tts::DecoderConfig,
        vb: VarBuilder,
        p: Precision,
    ) -> candle_core::Result<Self> {
        let h = cfg.hidden_size;
        // SECURITY: CWE-20 - only the layout this code implements is accepted.
        let kv = cfg.num_key_value_heads.unwrap_or(cfg.num_attention_heads);
        let ckv = cfg.num_cross_attention_key_value_heads.unwrap_or(kv);
        if cfg.rope_embeddings
            || kv != cfg.num_attention_heads
            || ckv != cfg.num_attention_heads
            || cfg.num_attention_heads == 0
            || !h.is_multiple_of(cfg.num_attention_heads)
        {
            candle_core::bail!("decoder-layout-unsupported");
        }
        let vd = vb.pp("model.decoder");
        let embed = (0..cfg.num_codebooks)
            .map(|i| embedding(cfg.vocab_size + 1, h, vd.pp("embed_tokens").pp(i)))
            .collect::<candle_core::Result<Vec<_>>>()?;
        let positions = vd.get((cfg.max_position_embeddings, h), "embed_positions.weights")?;
        let layers = (0..cfg.num_hidden_layers)
            .map(|i| {
                let l = vd.pp("layers").pp(i);
                Ok(Layer {
                    sa: Attn::load(h, l.pp("self_attn"), p)?,
                    sa_ln: layer_norm(h, 1e-5, l.pp("self_attn_layer_norm"))?,
                    ca: Attn::load(h, l.pp("encoder_attn"), p)?,
                    ca_ln: layer_norm(h, 1e-5, l.pp("encoder_attn_layer_norm"))?,
                    fc1: Lin::load(h, cfg.ffn_dim, l.pp("fc1"), p)?,
                    fc2: Lin::load(cfg.ffn_dim, h, l.pp("fc2"), p)?,
                    ln: layer_norm(h, 1e-5, l.pp("final_layer_norm"))?,
                })
            })
            .collect::<candle_core::Result<Vec<_>>>()?;
        let final_ln = layer_norm(h, 1e-5, vd.pp("layer_norm"))?;
        let heads_out = (0..cfg.num_codebooks)
            // The output heads stay f32: quantising them broke the end-token decision (run 2026-12-01_100038Z).
            .map(|i| Lin::load(h, cfg.vocab_size, vb.pp("lm_heads").pp(i), Precision::F32))
            .collect::<candle_core::Result<Vec<_>>>()?;
        Ok(Self {
            embed,
            positions,
            layers,
            final_ln,
            heads_out,
            act: cfg.activation_function,
            heads: cfg.num_attention_heads,
            hidden: h,
            self_kv: Vec::new(),
            cross_kv: Vec::new(),
        })
    }

    /// (1, t, hidden) -> (1, heads, t, head_dim), contiguous.
    fn split(&self, x: &Tensor) -> candle_core::Result<Tensor> {
        let (b, t, _) = x.dims3()?;
        x.reshape((b, t, self.heads, self.hidden / self.heads))?
            .transpose(1, 2)?
            .contiguous()
    }

    /// Starts a request: clears the self cache and projects the encoded
    /// description to keys and values once per layer.
    fn begin(&mut self, encoded: &Tensor) -> candle_core::Result<()> {
        self.self_kv = (0..self.layers.len()).map(|_| None).collect();
        let mut cross = Vec::with_capacity(self.layers.len());
        for l in &self.layers {
            cross.push((
                self.split(&l.ca.k.forward(encoded)?)?,
                self.split(&l.ca.v.forward(encoded)?)?,
            ));
        }
        self.cross_kv = cross;
        Ok(())
    }

    /// One attention: q (1,heads,t,d) against k, v; `mask` added when given.
    fn attend(
        q: &Tensor,
        k: &Tensor,
        v: &Tensor,
        mask: Option<&Tensor>,
    ) -> candle_core::Result<Tensor> {
        let w = q.matmul(&k.t()?)?;
        let w = match mask {
            Some(m) => w.broadcast_add(m)?,
            None => w,
        };
        candle_nn::ops::softmax_last_dim(&w)?.matmul(v)
    }

    /// Runs one step. `ids` is (1, codebooks, 1); `prompt` is the embedded
    /// text prompt on the first step only; `pos` is the position offset.
    /// Returns per-codebook logits for the last position.
    fn step(
        &mut self,
        ids: &Tensor,
        prompt: Option<&Tensor>,
        pos: usize,
    ) -> candle_core::Result<Vec<Tensor>> {
        let (b, _, t) = ids.dims3()?;
        let mut x = Tensor::zeros((b, t, self.hidden), DType::F32, ids.device())?;
        for (i, e) in self.embed.iter().enumerate() {
            x = (x + ids.i((.., i))?.apply(e)?)?;
        }
        if let Some(p) = prompt {
            x = Tensor::cat(&[p, &x], 1)?;
        }
        let n = x.dim(1)?;
        let mut x = x.broadcast_add(&self.positions.i(pos..pos + n)?.unsqueeze(0)?)?;
        // A causal mask is only needed when several new positions go in at once.
        let mask = if n > 1 {
            Some(causal_mask(n, n, ids.device())?)
        } else {
            None
        };
        let scale = ((self.hidden / self.heads) as f64).powf(-0.5);
        for li in 0..self.layers.len() {
            let l = &self.layers[li];
            // Self attention with the growing cache.
            let hsa = x.apply(&l.sa_ln)?;
            let q = self.split(&(l.sa.q.forward(&hsa)? * scale)?)?;
            let k = self.split(&l.sa.k.forward(&hsa)?)?;
            let v = self.split(&l.sa.v.forward(&hsa)?)?;
            let (k, v) = match &self.self_kv[li] {
                Some((pk, pv)) => (Tensor::cat(&[pk, &k], 2)?, Tensor::cat(&[pv, &v], 2)?),
                None => (k, v),
            };
            let a = Self::attend(&q, &k, &v, mask.as_ref())?;
            self.self_kv[li] = Some((k, v));
            let l = &self.layers[li];
            let a = a
                .transpose(1, 2)?
                .reshape((b, n, self.hidden))?
                .apply(&l.sa.o)?;
            x = (x + a)?;
            // Cross attention over the cached description keys and values.
            let hca = x.apply(&l.ca_ln)?;
            let q = self.split(&(l.ca.q.forward(&hca)? * scale)?)?;
            let (ck, cv) = &self.cross_kv[li];
            let a = Self::attend(&q, ck, cv, None)?;
            let a = a
                .transpose(1, 2)?
                .reshape((b, n, self.hidden))?
                .apply(&l.ca.o)?;
            x = (x + a)?;
            // Feed-forward.
            let f = x
                .apply(&l.ln)?
                .apply(&l.fc1)?
                .apply(&self.act)?
                .apply(&l.fc2)?;
            x = (x + f)?;
        }
        let last = x.apply(&self.final_ln)?.i((.., n - 1..n, ..))?;
        self.heads_out
            .iter()
            .map(|h| last.apply(h)?.squeeze(1)?.squeeze(0))
            .collect()
    }
}

/// The loaded model.
pub struct ParlerTts {
    tokenizer: Tokenizer,
    text_encoder: t5::T5EncoderModel,
    enc_to_dec_proj: Option<Linear>,
    embed_prompts: Embedding,
    decoder: FastDecoder,
    audio: dac::Model,
    start_id: u32,
    pad_id: u32,
    num_codebooks: usize,
    device: Device,
    /// SHA-256 of the weights file, for the provenance mark.
    pub model_sha256: String,
    /// OGEC-5: set by another thread (barge-in, client gone) to stop the
    /// running generation before its next decoder step.
    cancel: Option<Arc<AtomicBool>>,
}

impl ParlerTts {
    /// Loads the folder.
    ///
    /// # Errors
    /// `not-a-parler-folder`, `model-file-*`, `config-invalid`,
    /// `tokenizer-invalid`, `weights-invalid`, `model-load-failed:...`.
    ///
    /// # Security
    /// safetensors only, read into memory through a size cap; the config is
    /// parsed by serde into typed fields (unknown keys ignored).
    pub fn load(dir: &Path) -> Result<Self, String> {
        Self::load_with(dir, Precision::F32)
    }

    /// Loads the folder with the decoder's linear layers at precision `p`
    /// (errors as [`ParlerTts::load`]).
    pub fn load_with(dir: &Path, p: Precision) -> Result<Self, String> {
        if !is_parler_folder(dir) {
            return Err("not-a-parler-folder".into());
        }
        let device = Device::Cpu;
        let cfg_bytes = read_capped(&dir.join("config.json"), MAX_CONFIG_BYTES)?;
        let cfg: parler_tts::Config =
            serde_json::from_slice(&cfg_bytes).map_err(|_| "config-invalid".to_string())?;
        // SECURITY: CWE-20 - the decoding below assumes the tiny v1 layout.
        if cfg.decoder.num_codebooks == 0 || cfg.decoder.num_codebooks > 32 {
            return Err("config-invalid".into());
        }
        let mut tokenizer = Tokenizer::from_file(dir.join("tokenizer.json"))
            .map_err(|_| "tokenizer-invalid".to_string())?;
        tokenizer
            .with_padding(None)
            .with_truncation(None)
            .map_err(|_| "tokenizer-invalid".to_string())?;
        let bytes = read_capped(&dir.join("model.safetensors"), MAX_WEIGHTS_BYTES)?;
        let model_sha256 = crate::media_provenance::sha256_hex(&bytes);
        let vb = VarBuilder::from_buffered_safetensors(bytes, DType::F32, &device)
            .map_err(|_| "weights-invalid".to_string())?;
        // The same tensor names as candle's `parler_tts::Model::new`.
        let fail = |e: candle_core::Error| format!("model-load-failed:{}", e2s(e));
        let text_encoder =
            t5::T5EncoderModel::load(vb.pp("text_encoder"), &cfg.text_encoder).map_err(fail)?;
        let enc_to_dec_proj = if cfg.text_encoder.d_model != cfg.decoder.hidden_size {
            Some(
                linear_b(
                    cfg.text_encoder.d_model,
                    cfg.decoder.hidden_size,
                    true,
                    vb.pp("enc_to_dec_proj"),
                )
                .map_err(fail)?,
            )
        } else {
            None
        };
        let embed_prompts = embedding(
            cfg.vocab_size,
            cfg.decoder.hidden_size,
            vb.pp("embed_prompts"),
        )
        .map_err(fail)?;
        let decoder = FastDecoder::load(&cfg.decoder, vb.pp("decoder"), p).map_err(fail)?;
        let audio =
            dac::Model::new(&cfg.audio_encoder, vb.pp("audio_encoder.model")).map_err(fail)?;
        Ok(Self {
            tokenizer,
            text_encoder,
            enc_to_dec_proj,
            embed_prompts,
            decoder,
            audio,
            start_id: cfg.decoder_start_token_id,
            pad_id: cfg.pad_token_id,
            num_codebooks: cfg.decoder.num_codebooks,
            device,
            model_sha256,
            cancel: None,
        })
    }

    /// Installs (or clears with `None`) the shared cancel flag checked
    /// before every decoder step (OGEC-5). The flag is read only; the engine
    /// never resets it, so the owner decides when a new run may start.
    ///
    /// Security: lets a barge-in or a departed client free the engine within
    /// one decoder step (CWE-400, NIST SC-5), without killing the thread.
    pub fn set_cancel_flag(&mut self, flag: Option<Arc<AtomicBool>>) {
        self.cancel = flag;
    }

    fn cancelled(&self) -> bool {
        self.cancel
            .as_ref()
            .is_some_and(|f| f.load(Ordering::Acquire))
    }

    fn tokens(&self, s: &str, cap: usize) -> Result<Tensor, String> {
        let enc = self
            .tokenizer
            .encode(s, true)
            .map_err(|_| "tokenize-failed".to_string())?;
        let mut ids = enc.get_ids().to_vec();
        if ids.len() > cap {
            return Err("text-too-long".into());
        }
        if ids.is_empty() {
            ids.push(1); // T5 end-of-sequence keeps the shape valid; caller already refused empty text
        }
        Tensor::new(ids.as_slice(), &self.device)
            .and_then(|t| t.unsqueeze(0))
            .map_err(e2s)
    }

    /// Speaks `text` in the voice `description`, calling `on_chunk` as audio
    /// becomes ready. `seconds_cap` bounds the speech length (1..=30 s); the
    /// model stops earlier on its own end token.
    ///
    /// Generation follows candle's `parler_tts::Model::generate` step for
    /// step (same mask, same sampling order, same stop rule), so with the
    /// whole-clip plan the samples equal a decode of `generate`'s codes.
    ///
    /// # Errors
    /// `text-empty`, `text-too-long`, `parameters-out-of-range`,
    /// `stream-plan-invalid`, or a candle error string.
    pub fn generate_streaming(
        &mut self,
        text: &str,
        description: &str,
        seed: u64,
        temperature: f64,
        seconds_cap: f64,
        plan: StreamPlan,
        on_chunk: &mut dyn FnMut(AudioChunk) -> bool,
    ) -> Result<StreamReport, String> {
        let t_start = std::time::Instant::now();
        // SECURITY: CWE-20 / CWE-400 - every limit before any tensor is built.
        if text.trim().is_empty() {
            return Err("text-empty".into());
        }
        if text.chars().count() > MAX_TEXT_CHARS
            || description.chars().count() > MAX_DESCRIPTION_CHARS
        {
            return Err("text-too-long".into());
        }
        if !(1.0..=MAX_SECONDS).contains(&seconds_cap) || !(0.0..=2.0).contains(&temperature) {
            return Err("parameters-out-of-range".into());
        }
        plan.validate()?;
        let description = if description.trim().is_empty() {
            DEFAULT_DESCRIPTION
        } else {
            description
        };
        let prompt_tokens = self.tokens(text, MAX_TEXT_TOKENS)?;
        let desc_tokens = self.tokens(description, MAX_DESCRIPTION_TOKENS)?;
        let ncb = self.num_codebooks;
        // Frames the cap allows, plus the delay of the last codebook.
        let max_frames =
            (seconds_cap * SAMPLE_RATE as f64 / SAMPLES_PER_FRAME as f64).ceil() as usize;
        let max_steps = max_frames + ncb;
        let sampling = if temperature <= 1e-4 {
            Sampling::ArgMax
        } else {
            Sampling::TopK {
                k: TOP_K,
                temperature,
            }
        };
        let mut lp = LogitsProcessor::from_sampling(seed, sampling);

        self.text_encoder.clear_kv_cache();
        let encoded = self.text_encoder.forward(&desc_tokens).map_err(e2s)?;
        let encoded = match self.enc_to_dec_proj.as_ref() {
            None => encoded,
            Some(p) => encoded.apply(p).map_err(e2s)?,
        };
        let prompt_hs = prompt_tokens.apply(&self.embed_prompts).map_err(e2s)?;
        let prompt_len = prompt_hs.dim(1).map_err(e2s)?;
        // Cross-attention keys and values once per request (OGEC-6b).
        self.decoder.begin(&encoded).map_err(e2s)?;
        let (start_id, pad_id) = (self.start_id, self.pad_id);
        let mut cur = vec![start_id; ncb];
        // per_cb[k][f] = token of codebook k for frame f (delay already undone).
        let mut per_cb: Vec<Vec<u32>> = vec![Vec::new(); ncb];
        let mut sent = 0usize;
        let mut report = StreamReport::default();
        let chunk = if plan.chunk_frames == 0 {
            usize::MAX
        } else {
            plan.chunk_frames
        };
        let mut step = 0usize;
        let mut finished = false;
        while !finished {
            if step >= max_steps {
                break;
            }
            // OGEC-5: a barge-in or a departed client stops here, before the
            // next step's work; no further chunk is emitted.
            if self.cancelled() {
                report.cancelled = true;
                report.total_ms = t_start.elapsed().as_secs_f64() * 1000.0;
                return Ok(report);
            }
            let input =
                Tensor::from_slice(cur.as_slice(), (1, ncb, 1), &self.device).map_err(e2s)?;
            let (phs, pos) = if step == 0 {
                (Some(&prompt_hs), 0)
            } else {
                (None, step + prompt_len)
            };
            let logits = self.decoder.step(&input, phs, pos).map_err(e2s)?;
            for (k, l) in logits.iter().enumerate() {
                // The delay pattern: codebook k starts k steps late.
                if k > step {
                    break;
                }
                if cur[k] != pad_id {
                    cur[k] = lp.sample(l).map_err(e2s)?;
                }
            }
            report.decoder_steps += 1;
            step += 1;
            if cur.iter().all(|&t| t == pad_id) {
                finished = true;
            } else {
                for (k, &t) in cur.iter().enumerate() {
                    if t != start_id && t != pad_id {
                        per_cb[k].push(t);
                    }
                }
            }
            let complete = complete_frames(&per_cb);
            // Emit full chunks while at least one frame stays unsent, so the
            // final flush always has a chunk to mark `last` (the end is only
            // known when the model emits its end token).
            while !finished
                && chunk != usize::MAX
                && complete > sent + chunk + plan.lookahead_frames
            {
                // OGEC-5: a cancel raised during the step skips the codec
                // decode (the longest uninterruptible piece, up to about 1 s
                // on 4 vCPU), so the engine is freed sooner.
                if self.cancelled() {
                    report.cancelled = true;
                    report.total_ms = t_start.elapsed().as_secs_f64() * 1000.0;
                    return Ok(report);
                }
                let end = sent + chunk;
                let c = self.chunk_at(&per_cb, sent, end, complete, &plan, t_start, false)?;
                if !emit(c, &mut report, &mut sent, end, on_chunk) {
                    report.total_ms = t_start.elapsed().as_secs_f64() * 1000.0;
                    return Ok(report);
                }
            }
        }
        // Flush the rest as the last chunk (frames 0..complete are all known).
        let complete = complete_frames(&per_cb);
        // OGEC-5: no final decode for a run that was cancelled meanwhile.
        if self.cancelled() {
            report.cancelled = true;
            report.total_ms = t_start.elapsed().as_secs_f64() * 1000.0;
            return Ok(report);
        }
        if complete > sent {
            let c = self.chunk_at(&per_cb, sent, complete, complete, &plan, t_start, true)?;
            emit(c, &mut report, &mut sent, complete, on_chunk);
        }
        report.total_ms = t_start.elapsed().as_secs_f64() * 1000.0;
        Ok(report)
    }

    #[allow(clippy::too_many_arguments)]
    fn chunk_at(
        &self,
        per_cb: &[Vec<u32>],
        start: usize,
        end: usize,
        known: usize,
        plan: &StreamPlan,
        t_start: std::time::Instant,
        last: bool,
    ) -> Result<AudioChunk, String> {
        let samples = self.decode_window(per_cb, start, end, known, plan)?;
        Ok(AudioChunk {
            first_frame: start,
            sample_offset: start * SAMPLES_PER_FRAME,
            samples,
            elapsed_ms: t_start.elapsed().as_secs_f64() * 1000.0,
            last,
        })
    }

    /// Decodes frames `start..end` with up to `context_frames` sent frames on
    /// the left and `lookahead_frames` known frames on the right; returns only
    /// the samples of `start..end`.
    fn decode_window(
        &self,
        per_cb: &[Vec<u32>],
        start: usize,
        end: usize,
        known: usize,
        plan: &StreamPlan,
    ) -> Result<Vec<i16>, String> {
        let left = start.saturating_sub(plan.context_frames);
        let right = (end + plan.lookahead_frames).min(known).max(end);
        let n = right - left;
        let mut codes: Vec<u32> = Vec::with_capacity(per_cb.len() * n);
        for row in per_cb {
            codes.extend_from_slice(&row[left..right]);
        }
        let codes = Tensor::from_vec(codes, (1, per_cb.len(), n), &self.device).map_err(e2s)?;
        let wav = self.audio.decode_codes(&codes).map_err(e2s)?;
        let samples = wav
            .flatten_all()
            .and_then(|t| t.to_vec1::<f32>())
            .map_err(e2s)?;
        let from = (start - left) * SAMPLES_PER_FRAME;
        let to = (end - left) * SAMPLES_PER_FRAME;
        if samples.len() < to {
            return Err("codec-output-short".into());
        }
        Ok(samples[from..to]
            .iter()
            .map(|&s| (s.clamp(-1.0, 1.0) * 32767.0) as i16)
            .collect())
    }
}

/// Records a chunk in the report, advances `sent`, hands it out; false = stop.
fn emit(
    c: AudioChunk,
    report: &mut StreamReport,
    sent: &mut usize,
    end: usize,
    on_chunk: &mut dyn FnMut(AudioChunk) -> bool,
) -> bool {
    if report.first_chunk_ms.is_none() {
        report.first_chunk_ms = Some(c.elapsed_ms);
    }
    report.chunks += 1;
    *sent = end;
    if !on_chunk(c) {
        report.cancelled = true;
        return false;
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn complete_frames_is_the_shortest_codebook() {
        assert_eq!(
            complete_frames(&[vec![1, 2, 3], vec![1, 2], vec![1, 2, 3, 4]]),
            2
        );
        assert_eq!(complete_frames(&[]), 0);
    }

    #[test]
    fn causal_mask_matches_the_prompt_and_step_shapes() {
        let d = Device::Cpu;
        let m = causal_mask(3, 3, &d).unwrap().to_vec2::<f32>().unwrap();
        assert_eq!(m[0][0], 0.0);
        assert!(m[0][1].is_infinite() && m[0][2].is_infinite());
        assert_eq!(m[2], vec![0.0, 0.0, 0.0]);
        // One new query over five cached keys sees all of them.
        let one = causal_mask(1, 5, &d).unwrap().to_vec2::<f32>().unwrap();
        assert!(one[0].iter().all(|&v| v == 0.0));
    }

    #[test]
    fn a_folder_without_the_files_is_refused() {
        let dir = std::env::temp_dir().join(format!("ogec_tts_empty_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        assert!(!is_parler_folder(&dir));
        assert_eq!(ParlerTts::load(&dir).err().unwrap(), "not-a-parler-folder");
        std::fs::remove_dir_all(&dir).ok();
    }

    /// OGEC-6b: the cached-cross-attention decoder must give the same speech
    /// as candle's own `parler_tts::Model::generate` (same seed, greedy and
    /// sampled). Runs only when NEXUS_PARLER_DIR points at the installed model.
    #[test]
    fn live_fast_decoder_matches_candle_generate() {
        let Ok(dir) = std::env::var("NEXUS_PARLER_DIR") else {
            return;
        };
        let dir = Path::new(&dir);
        let mut tts = ParlerTts::load(dir).unwrap();
        let cfg: parler_tts::Config =
            serde_json::from_slice(&std::fs::read(dir.join("config.json")).unwrap()).unwrap();
        let vb = VarBuilder::from_buffered_safetensors(
            std::fs::read(dir.join("model.safetensors")).unwrap(),
            DType::F32,
            &Device::Cpu,
        )
        .unwrap();
        let mut reference = parler_tts::Model::new(&cfg, vb).unwrap();
        let text = "Good morning, everyone.";
        for (seed, temp) in [(5u64, 0.0f64), (11, 1.0)] {
            let mut ours = Vec::new();
            tts.generate_streaming(
                text,
                "",
                seed,
                temp,
                10.0,
                StreamPlan::whole_clip(),
                &mut |c| {
                    ours.extend(c.samples);
                    true
                },
            )
            .unwrap();
            let sampling = if temp <= 1e-4 {
                Sampling::ArgMax
            } else {
                Sampling::TopK {
                    k: TOP_K,
                    temperature: temp,
                }
            };
            let p = tts.tokens(text, MAX_TEXT_TOKENS).unwrap();
            let d = tts
                .tokens(DEFAULT_DESCRIPTION, MAX_DESCRIPTION_TOKENS)
                .unwrap();
            let max_steps =
                (10.0 * SAMPLE_RATE as f64 / SAMPLES_PER_FRAME as f64).ceil() as usize + 9;
            let codes = reference
                .generate(
                    &p,
                    &d,
                    LogitsProcessor::from_sampling(seed, sampling),
                    max_steps,
                )
                .unwrap();
            let per_cb: Vec<Vec<u32>> = codes.to_vec2::<u32>().unwrap();
            let n = complete_frames(&per_cb);
            let theirs = tts
                .decode_window(&per_cb, 0, n, n, &StreamPlan::whole_clip())
                .unwrap();
            assert_eq!(ours.len(), theirs.len(), "seed {seed}");
            let diff = ours.iter().zip(&theirs).filter(|(a, b)| a != b).count();
            assert_eq!(diff, 0, "seed {seed}: {diff} samples differ");
        }
    }

    /// Runs only when NEXUS_PARLER_DIR points at the installed model.
    #[test]
    fn live_streaming_equals_whole_clip_length_and_validates_inputs() {
        let Ok(dir) = std::env::var("NEXUS_PARLER_DIR") else {
            return;
        };
        let mut tts = ParlerTts::load(Path::new(&dir)).unwrap();
        let mut sink = |_c: AudioChunk| true;
        assert_eq!(
            tts.generate_streaming("  ", "", 1, 1.0, 5.0, StreamPlan::whole_clip(), &mut sink)
                .unwrap_err(),
            "text-empty"
        );
        assert_eq!(
            tts.generate_streaming("hi", "", 1, 1.0, 31.0, StreamPlan::whole_clip(), &mut sink)
                .unwrap_err(),
            "parameters-out-of-range"
        );
        let mut whole = Vec::new();
        tts.generate_streaming(
            "Hello there.",
            "",
            3,
            1.0,
            5.0,
            StreamPlan::whole_clip(),
            &mut |c| {
                whole.extend(c.samples);
                true
            },
        )
        .unwrap();
        let mut streamed = Vec::new();
        let mut off_ok = true;
        let plan = StreamPlan {
            chunk_frames: 20,
            context_frames: 40,
            lookahead_frames: 3,
        };
        tts.generate_streaming("Hello there.", "", 3, 1.0, 5.0, plan, &mut |c| {
            off_ok &= c.sample_offset == streamed.len();
            streamed.extend(c.samples);
            true
        })
        .unwrap();
        assert!(off_ok);
        assert_eq!(whole.len(), streamed.len());
        assert!(!whole.is_empty());
    }
}
