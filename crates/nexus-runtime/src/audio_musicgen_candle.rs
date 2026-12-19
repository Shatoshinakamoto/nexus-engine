// =============================================================================
// File: crates/nexus-runtime/src/audio_musicgen_candle.rs
// Purpose: A real text-to-music backend on the CPU: MusicGen small (a T5 text
//          encoder, a 24-layer decoder over four EnCodec codebooks, the EnCodec
//          decoder) written on candle. Where it fits: `audio_produce.rs` drives it
//          for `POST /v1/nexus/audio/generate` (task `text-to-audio`).
// Inputs:  A prompt, a duration, a seed, a temperature and a top-k, and a folder
//          `<models>/musicgen-small/` (config.json, model.safetensors,
//          tokenizer.json). The weights are CC-BY-NC 4.0: the user installs them
//          with `fetch_models.py fetch musicgen-small --accept-licence
//          musicgen-small`; this project never bundles them.
// Outputs: 32 kHz mono 16-bit PCM samples, or a named refusal.
// Trust boundary: the prompt and the numbers come from the client; the weights
//          come from a folder the user installed (hash-pinned by the fetch script).
// Security controls:
//   - CWE-400 / NIST SC-5: duration 1 to 30 s, one run at a time (the engine
//     lives behind a mutex in the caller), model files read through a size cap.
//   - CWE-20: every number is range-checked before any tensor is built.
//   - CWE-502: weights are read from safetensors only (no pickle), from memory.
//   - Determinism: the same seed, prompt and build give the same samples.
// Dependencies: candle-core, candle-nn, candle-transformers (T5 encoder, EnCodec;
//          already pinned in the workspace), tokenizers. The decoder, the delay
//          pattern and the sampler are written here; the layout follows the
//          MusicGen paper and the published model code (Apache-2.0 / MIT family).
// =============================================================================

use std::path::Path;

use candle_core::{DType, Device, IndexOp, Module, Tensor, D};
use candle_nn::{
    embedding, layer_norm, linear, linear_no_bias, Embedding, LayerNorm, Linear, VarBuilder,
};
use candle_transformers::models::{encodec, t5};
use tokenizers::Tokenizer;

/// Frames per second of the EnCodec token stream.
pub const FRAME_RATE: usize = 50;
/// Output sample rate.
pub const SAMPLE_RATE: u32 = 32_000;
/// Longest clip (seconds).
pub const MAX_SECONDS: f64 = 30.0;
/// Shortest clip (seconds).
pub const MIN_SECONDS: f64 = 1.0;
const CODEBOOKS: usize = 4;
const VOCAB: usize = 2048;
/// Start and padding token of the decoder.
const PAD: u32 = 2048;
const HIDDEN: usize = 1024;
const HEADS: usize = 16;
const LAYERS: usize = 24;
const FFN: usize = 4096;
const GUIDANCE: f32 = 3.0;
const MAX_WEIGHTS_BYTES: u64 = 4 * 1024 * 1024 * 1024;
const MAX_PROMPT_TOKENS: usize = 128;

/// True when the folder has the files the backend needs.
pub fn is_musicgen_folder(dir: &Path) -> bool {
    ["config.json", "model.safetensors", "tokenizer.json"]
        .iter()
        .all(|f| dir.join(f).is_file())
}

/// The folder to use: `<models>/musicgen-small` or any `<models>/musicgen*` folder with the layout.
pub fn find_musicgen_dir(models_dir: &Path) -> Option<std::path::PathBuf> {
    let mut found: Vec<std::path::PathBuf> = std::fs::read_dir(models_dir)
        .ok()?
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .filter(|p| {
            p.is_dir()
                && p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.starts_with("musicgen"))
                && is_musicgen_folder(p)
        })
        .collect();
    found.sort();
    found.into_iter().next()
}

fn e2s(e: impl std::fmt::Display) -> String {
    e.to_string().chars().take(120).collect()
}

fn encodec_config() -> encodec::Config {
    encodec::Config {
        audio_channels: 1,
        chunk_length_s: None,
        codebook_dim: Some(128),
        codebook_size: 2048,
        compress: 2,
        dilation_growth_rate: 2,
        hidden_size: 128,
        kernel_size: 7,
        last_kernel_size: 7,
        norm_type: encodec::NormType::WeightNorm,
        normalize: false,
        num_filters: 64,
        num_lstm_layers: 2,
        num_residual_layers: 1,
        overlap: None,
        // The reference pads by reflection; candle supports replication only (a faint edge difference).
        pad_mode: encodec::PadMode::Replicate,
        residual_kernel_size: 3,
        sampling_rate: 32_000,
        target_bandwidths: vec![2.2],
        trim_right_ratio: 1.0,
        upsampling_ratios: vec![8, 5, 4, 4],
        use_causal_conv: false,
        use_conv_shortcut: false,
    }
}

struct Attention {
    q: Linear,
    k: Linear,
    v: Linear,
    o: Linear,
}

impl Attention {
    fn load(vb: VarBuilder) -> candle_core::Result<Self> {
        Ok(Self {
            q: linear_no_bias(HIDDEN, HIDDEN, vb.pp("q_proj"))?,
            k: linear_no_bias(HIDDEN, HIDDEN, vb.pp("k_proj"))?,
            v: linear_no_bias(HIDDEN, HIDDEN, vb.pp("v_proj"))?,
            o: linear_no_bias(HIDDEN, HIDDEN, vb.pp("out_proj"))?,
        })
    }
    /// (B, T, HIDDEN) -> (B, HEADS, T, head_dim)
    fn split(x: &Tensor) -> candle_core::Result<Tensor> {
        let (b, t, _) = x.dims3()?;
        x.reshape((b, t, HEADS, HIDDEN / HEADS))?
            .transpose(1, 2)?
            .contiguous()
    }
    /// Attention of `q` over the given keys and values; no mask is needed because
    /// the decoder runs one position at a time over its own past.
    fn attend(&self, q: &Tensor, k: &Tensor, v: &Tensor) -> candle_core::Result<Tensor> {
        let scale = 1.0 / ((HIDDEN / HEADS) as f64).sqrt();
        let w = (q.matmul(&k.transpose(2, 3)?.contiguous()?)? * scale)?;
        let w = candle_nn::ops::softmax_last_dim(&w)?;
        let (b, _, t, _) = q.dims4()?;
        let out = w
            .matmul(v)?
            .transpose(1, 2)?
            .contiguous()?
            .reshape((b, t, HIDDEN))?;
        self.o.forward(&out)
    }
}

struct Layer {
    sa: Attention,
    sa_ln: LayerNorm,
    ca: Attention,
    ca_ln: LayerNorm,
    fc1: Linear,
    fc2: Linear,
    ln: LayerNorm,
}

struct Decoder {
    embed: Vec<Embedding>,
    positions: Tensor,
    layers: Vec<Layer>,
    final_ln: LayerNorm,
    heads: Vec<Linear>,
}

impl Decoder {
    fn load(vb: VarBuilder) -> candle_core::Result<Self> {
        let m = vb.pp("model.decoder");
        let embed = (0..CODEBOOKS)
            .map(|i| embedding(VOCAB + 1, HIDDEN, m.pp(format!("embed_tokens.{i}"))))
            .collect::<candle_core::Result<Vec<_>>>()?;
        // The sinusoidal table ships in the checkpoint.
        let positions = m.pp("embed_positions").get((2048, HIDDEN), "weights")?;
        let layers = (0..LAYERS)
            .map(|i| {
                let l = m.pp(format!("layers.{i}"));
                Ok(Layer {
                    sa: Attention::load(l.pp("self_attn"))?,
                    sa_ln: layer_norm(HIDDEN, 1e-5, l.pp("self_attn_layer_norm"))?,
                    ca: Attention::load(l.pp("encoder_attn"))?,
                    ca_ln: layer_norm(HIDDEN, 1e-5, l.pp("encoder_attn_layer_norm"))?,
                    fc1: linear_no_bias(HIDDEN, FFN, l.pp("fc1"))?,
                    fc2: linear_no_bias(FFN, HIDDEN, l.pp("fc2"))?,
                    ln: layer_norm(HIDDEN, 1e-5, l.pp("final_layer_norm"))?,
                })
            })
            .collect::<candle_core::Result<Vec<_>>>()?;
        let final_ln = layer_norm(HIDDEN, 1e-5, m.pp("layer_norm"))?;
        let heads = (0..CODEBOOKS)
            .map(|i| linear_no_bias(HIDDEN, VOCAB, vb.pp(format!("lm_heads.{i}"))))
            .collect::<candle_core::Result<Vec<_>>>()?;
        Ok(Self {
            embed,
            positions,
            layers,
            final_ln,
            heads,
        })
    }
}

/// One generation's state: the cache of past keys and values per layer, and the
/// cross-attention keys and values computed once from the text.
struct Run {
    past: Vec<Option<(Tensor, Tensor)>>,
    cross: Vec<(Tensor, Tensor)>,
}

/// A small seeded generator (SplitMix64).
struct Rng(u64);
impl Rng {
    fn unit(&mut self) -> f64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        ((z ^ (z >> 31)) >> 11) as f64 / (1u64 << 53) as f64
    }
}

/// The loaded model.
pub struct MusicGen {
    tokenizer: Tokenizer,
    text: t5::T5EncoderModel,
    proj: Linear,
    audio: encodec::Model,
    dec: Decoder,
    device: Device,
    /// SHA-256 of the weights file, for the provenance mark.
    pub model_sha256: String,
}

fn read_capped(path: &Path) -> Result<Vec<u8>, String> {
    let meta = std::fs::metadata(path).map_err(|_| "model-file-missing".to_string())?;
    if meta.len() > MAX_WEIGHTS_BYTES {
        return Err("model-file-too-large".into());
    }
    std::fs::read(path).map_err(|_| "model-file-unreadable".to_string())
}

impl MusicGen {
    /// Loads the folder. SECURITY: safetensors only, read into memory, no unsafe mapping.
    pub fn load(dir: &Path) -> Result<Self, String> {
        if !is_musicgen_folder(dir) {
            return Err("not-a-musicgen-folder".into());
        }
        let device = Device::Cpu;
        let mut tokenizer = Tokenizer::from_file(dir.join("tokenizer.json"))
            .map_err(|_| "tokenizer-invalid".to_string())?;
        tokenizer
            .with_padding(None)
            .with_truncation(None)
            .map_err(|_| "tokenizer-invalid".to_string())?;
        let bytes = read_capped(&dir.join("model.safetensors"))?;
        let model_sha256 = crate::media_provenance::sha256_hex(&bytes);
        let vb = VarBuilder::from_buffered_safetensors(bytes, DType::F32, &device)
            .map_err(|_| "weights-invalid".to_string())?;
        let text = t5::T5EncoderModel::load(vb.pp("text_encoder"), &t5::Config::musicgen_small())
            .map_err(|e| format!("text-encoder-load-failed:{}", e2s(e)))?;
        let proj = linear(768, HIDDEN, vb.pp("enc_to_dec_proj"))
            .map_err(|e| format!("projection-load-failed:{}", e2s(e)))?;
        let audio = encodec::Model::new(&encodec_config(), vb.pp("audio_encoder"))
            .map_err(|e| format!("audio-codec-load-failed:{}", e2s(e)))?;
        let dec = Decoder::load(vb.pp("decoder"))
            .map_err(|e| format!("decoder-load-failed:{}", e2s(e)))?;
        Ok(Self {
            tokenizer,
            text,
            proj,
            audio,
            dec,
            device,
            model_sha256,
        })
    }

    fn step(
        &self,
        run: &mut Run,
        ids: &[u32; CODEBOOKS],
        pos: usize,
    ) -> candle_core::Result<Vec<Vec<f32>>> {
        // Two rows: the prompted one and the unprompted one (guidance). Both see the same tokens.
        let mut x = Tensor::zeros((2, 1, HIDDEN), DType::F32, &self.device)?;
        for (k, e) in self.dec.embed.iter().enumerate() {
            let t = Tensor::new(&[ids[k], ids[k]], &self.device)?.unsqueeze(1)?;
            x = (x + e.forward(&t)?)?;
        }
        x = x.broadcast_add(&self.dec.positions.narrow(0, pos, 1)?.unsqueeze(0)?)?;
        for (li, l) in self.dec.layers.iter().enumerate() {
            let h = l.sa_ln.forward(&x)?;
            let q = Attention::split(&l.sa.q.forward(&h)?)?;
            let k = Attention::split(&l.sa.k.forward(&h)?)?;
            let v = Attention::split(&l.sa.v.forward(&h)?)?;
            let (k, v) = match run.past[li].take() {
                Some((pk, pv)) => (Tensor::cat(&[&pk, &k], 2)?, Tensor::cat(&[&pv, &v], 2)?),
                None => (k, v),
            };
            x = (x + l.sa.attend(&q, &k, &v)?)?;
            run.past[li] = Some((k, v));
            // Cross-attention over the text. The unprompted row sees zeros, whose values are zero, so it adds nothing.
            let h = l.ca_ln.forward(&x)?;
            let q = Attention::split(&l.ca.q.forward(&h)?)?;
            let (ck, cv) = &run.cross[li];
            x = (x + l.ca.attend(&q, ck, cv)?)?;
            let h = l.ln.forward(&x)?;
            x = (x + l.fc2.forward(&l.fc1.forward(&h)?.gelu_erf()?)?)?;
        }
        let x = self.dec.final_ln.forward(&x)?;
        let mut out = Vec::with_capacity(CODEBOOKS);
        for head in &self.dec.heads {
            let lg = candle_nn::ops::log_softmax(
                &head.forward(&x)?.squeeze(1)?.to_dtype(DType::F32)?,
                D::Minus1,
            )?;
            let cond = lg.i(0)?;
            let uncond = lg.i(1)?;
            let g = (&uncond + ((&cond - &uncond)? * GUIDANCE as f64)?)?;
            out.push(g.to_vec1::<f32>()?);
        }
        Ok(out)
    }

    /// Generates `seconds` of music. Returns 16-bit PCM samples at [`SAMPLE_RATE`].
    ///
    /// Same as [`MusicGen::generate_streaming`] with one chunk covering the
    /// whole clip (so the codec decodes all frames at once, as before OGEC-4).
    pub fn generate(
        &mut self,
        prompt: &str,
        seconds: f64,
        seed: u64,
        temperature: f32,
        top_k: usize,
    ) -> Result<Vec<i16>, String> {
        let mut out = Vec::new();
        let plan = StreamPlan::whole_clip();
        self.generate_streaming(prompt, seconds, seed, temperature, top_k, plan, &mut |c| {
            out.extend_from_slice(&c.samples);
            true
        })?;
        Ok(out)
    }

    #[allow(clippy::too_many_arguments)]
    /// OGEC-4: generates `seconds` of music and hands it out in chunks while
    /// the decoder is still generating later frames.
    ///
    /// A codec frame (20 ms) is complete once all four codebooks hold it,
    /// which, because of the delay pattern, is 3 decoder steps after its
    /// first codebook. Every `plan.chunk_frames` complete frames (plus
    /// `plan.lookahead_frames` held back as right context), the EnCodec
    /// decoder runs over the new frames with `plan.context_frames` of
    /// already-sent frames on the left, and only the samples of the new
    /// frames are emitted. `on_chunk` returns `false` to cancel: generation
    /// stops before the next decoder step and nothing more is emitted.
    ///
    /// Chunked decoding is close to, not identical with, decoding all frames
    /// at once (the codec's LSTM and convolutions see a window, not the whole
    /// clip); the OGEC-4 measurement reports the difference. With
    /// [`StreamPlan::whole_clip`] the output is the one-shot decode.
    ///
    /// Security: CWE-20 / CWE-400 - the same parameter ranges as `generate`,
    /// plus [`StreamPlan::validate`]; chunk sizes are bounded, so a stream
    /// never holds more than the clip.
    pub fn generate_streaming(
        &mut self,
        prompt: &str,
        seconds: f64,
        seed: u64,
        temperature: f32,
        top_k: usize,
        plan: StreamPlan,
        on_chunk: &mut dyn FnMut(AudioChunk) -> bool,
    ) -> Result<StreamReport, String> {
        self.generate_streaming_with_edits(
            prompt,
            seconds,
            seed,
            temperature,
            top_k,
            plan,
            on_chunk,
            &mut |_| None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    /// MPI-8: [`MusicGen::generate_streaming`] whose text conditioning can be switched while it runs.
    ///
    /// Before every decoder step, `next_prompt(complete_frames)` is asked for a new prompt; `complete_frames` is the
    /// number of frames already fully generated (the clip clock in 20 ms frames). When it returns `Some(text)`, the
    /// cross-attention keys and values are recomputed from `text` and every later step is conditioned on it. Frames
    /// already generated, the self-attention cache and the random sequence are kept, so with the same seed a clip
    /// with a switch equals the clip without one up to the switch point and continues from it.
    ///
    /// Security: the new prompt is tokenized and truncated exactly like the first one (`MAX_PROMPT_TOKENS`,
    /// CWE-400); an empty prompt is refused (`prompt-empty`). Callers gate its content before handing it in.
    ///
    /// # Errors
    /// As [`MusicGen::generate_streaming`].
    pub fn generate_streaming_with_edits(
        &mut self,
        prompt: &str,
        seconds: f64,
        seed: u64,
        temperature: f32,
        top_k: usize,
        plan: StreamPlan,
        on_chunk: &mut dyn FnMut(AudioChunk) -> bool,
        next_prompt: &mut dyn FnMut(usize) -> Option<String>,
    ) -> Result<StreamReport, String> {
        let t_start = std::time::Instant::now();
        // SECURITY: CWE-20 / CWE-400, ranges before any tensor is built.
        if !(MIN_SECONDS..=MAX_SECONDS).contains(&seconds)
            || !(0.0..=2.0).contains(&temperature)
            || top_k == 0
            || top_k > 500
        {
            return Err("parameters-out-of-range".into());
        }
        plan.validate()?;
        let frames = (seconds * FRAME_RATE as f64).round() as usize;
        let total = frames + CODEBOOKS; // positions 0..total; codebook k holds frames at k+1..=k+frames
        let cross = self.cross_for(prompt)?;
        let mut run = Run {
            past: (0..LAYERS).map(|_| None).collect(),
            cross,
        };
        let mut rng = Rng(seed);
        // tokens[k][pos]; position 0 is the start token for every codebook.
        let mut tokens = vec![vec![PAD; total]; CODEBOOKS];
        let mut sent_frames = 0usize; // frames already emitted as audio
        let mut report = StreamReport::default();
        let chunk = if plan.chunk_frames == 0 {
            frames
        } else {
            plan.chunk_frames
        };
        for pos in 0..total - 1 {
            // MPI-8: a prompt switch takes effect from this step on (frames already complete are kept).
            if let Some(p) = next_prompt((pos + 1).saturating_sub(CODEBOOKS).min(frames)) {
                run.cross = self.cross_for(&p)?;
            }
            let cur = [
                tokens[0][pos],
                tokens[1][pos],
                tokens[2][pos],
                tokens[3][pos],
            ];
            let logits = self.step(&mut run, &cur, pos).map_err(e2s)?;
            for k in 0..CODEBOOKS {
                let next = pos + 1;
                // The delay pattern: codebook k starts k steps late and ends k steps early.
                if next <= k || next > k + frames {
                    tokens[k][next] = PAD;
                } else {
                    tokens[k][next] = sample(&logits[k], temperature, top_k, rng.unit());
                }
            }
            report.decoder_steps += 1;
            // Frames 0..complete are fully known (the last codebook reached them).
            let complete = (pos + 1).saturating_sub(CODEBOOKS - 1).min(frames);
            let last = complete == frames;
            while sent_frames < frames
                && (last || complete >= sent_frames + chunk + plan.lookahead_frames)
            {
                let end = if last {
                    frames.min(sent_frames + chunk)
                } else {
                    sent_frames + chunk
                };
                let samples =
                    self.decode_window(&tokens, frames, sent_frames, end, complete, &plan)?;
                let c = AudioChunk {
                    first_frame: sent_frames,
                    sample_offset: sent_frames * SAMPLES_PER_FRAME,
                    samples,
                    elapsed_ms: t_start.elapsed().as_secs_f64() * 1000.0,
                    last: end == frames,
                };
                if report.first_chunk_ms.is_none() {
                    report.first_chunk_ms = Some(c.elapsed_ms);
                }
                report.chunks += 1;
                sent_frames = end;
                if !on_chunk(c) {
                    report.cancelled = true;
                    report.total_ms = t_start.elapsed().as_secs_f64() * 1000.0;
                    return Ok(report);
                }
            }
        }
        report.total_ms = t_start.elapsed().as_secs_f64() * 1000.0;
        Ok(report)
    }

    /// Cross-attention keys and values for `prompt` (conditioned row, then the unconditioned zero row), one pair per
    /// decoder layer.
    ///
    /// Security: the prompt is truncated to `MAX_PROMPT_TOKENS` (CWE-400); an empty prompt is refused.
    fn cross_for(&mut self, prompt: &str) -> Result<Vec<(Tensor, Tensor)>, String> {
        let enc = self
            .tokenizer
            .encode(prompt, true)
            .map_err(|_| "tokenize-failed".to_string())?;
        let mut ids: Vec<u32> = enc.get_ids().to_vec();
        ids.truncate(MAX_PROMPT_TOKENS);
        if ids.is_empty() {
            return Err("prompt-empty".into());
        }
        let t = Tensor::new(ids.as_slice(), &self.device)
            .and_then(|t| t.unsqueeze(0))
            .map_err(e2s)?;
        let h = self.text.forward(&t).map_err(e2s)?;
        let h = self.proj.forward(&h).map_err(e2s)?;
        let both = Tensor::cat(&[&h, &h.zeros_like().map_err(e2s)?], 0).map_err(e2s)?;
        self.dec
            .layers
            .iter()
            .map(|l| {
                Ok((
                    Attention::split(&l.ca.k.forward(&both)?)?,
                    Attention::split(&l.ca.v.forward(&both)?)?,
                ))
            })
            .collect::<candle_core::Result<Vec<_>>>()
            .map_err(e2s)
    }

    /// Decodes frames `start..end` (emitting only their samples) with up to
    /// `plan.context_frames` already-sent frames on the left and up to
    /// `plan.lookahead_frames` known frames (below `known`) on the right.
    fn decode_window(
        &self,
        tokens: &[Vec<u32>],
        frames: usize,
        start: usize,
        end: usize,
        known: usize,
        plan: &StreamPlan,
    ) -> Result<Vec<i16>, String> {
        let left = start.saturating_sub(plan.context_frames);
        let right = (end + plan.lookahead_frames)
            .min(known)
            .min(frames)
            .max(end);
        let n = right - left;
        // Undo the delay: frame f of codebook k sits at position k+1+f.
        let mut codes: Vec<u32> = Vec::with_capacity(CODEBOOKS * n);
        for (k, row) in tokens.iter().enumerate() {
            codes.extend_from_slice(&row[k + 1 + left..k + 1 + right]);
        }
        let codes = Tensor::from_vec(codes, (1, CODEBOOKS, n), &self.device).map_err(e2s)?;
        let wav = self.audio.decode(&codes).map_err(e2s)?;
        let samples = wav
            .flatten_all()
            .and_then(|t| t.to_vec1::<f32>())
            .map_err(e2s)?;
        // The codec's edge padding adds a few hundred samples at the end; the
        // window starts at frame `left`, so the new frames start at this offset.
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

/// Samples per 20 ms codec frame at 32 kHz.
pub const SAMPLES_PER_FRAME: usize = SAMPLE_RATE as usize / FRAME_RATE;

/// How a streamed generation is cut into chunks (all counts in 20 ms frames).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StreamPlan {
    /// Frames per emitted chunk; 0 means one chunk for the whole clip.
    pub chunk_frames: usize,
    /// Already-sent frames decoded again on the left for continuity.
    pub context_frames: usize,
    /// Known frames held back and decoded on the right (adds latency).
    pub lookahead_frames: usize,
}

impl StreamPlan {
    /// One chunk at the end: identical to the one-shot decode.
    pub fn whole_clip() -> Self {
        Self {
            chunk_frames: 0,
            context_frames: 0,
            lookahead_frames: 0,
        }
    }

    /// SECURITY: CWE-20 / CWE-400 - chunk 0 or 5..=500 frames, context and
    /// lookahead at most 250 frames (5 s) each.
    pub fn validate(&self) -> Result<(), String> {
        if (self.chunk_frames != 0 && !(5..=500).contains(&self.chunk_frames))
            || self.context_frames > 250
            || self.lookahead_frames > 250
        {
            return Err("stream-plan-invalid".into());
        }
        Ok(())
    }
}

/// One streamed piece of audio.
#[derive(Clone, Debug)]
pub struct AudioChunk {
    /// First codec frame in this chunk.
    pub first_frame: usize,
    /// Position of the first sample in the whole clip (the chunk's timestamp
    /// on the clip clock: `sample_offset / SAMPLE_RATE` seconds).
    pub sample_offset: usize,
    /// 16-bit PCM at [`SAMPLE_RATE`].
    pub samples: Vec<i16>,
    /// Time since the request started when the chunk was ready.
    pub elapsed_ms: f64,
    /// True for the final chunk.
    pub last: bool,
}

/// Timing of a streamed generation.
#[derive(Clone, Debug, Default, serde::Serialize)]
pub struct StreamReport {
    /// Request start to the first chunk.
    pub first_chunk_ms: Option<f64>,
    /// Request start to the end (or to the cancel).
    pub total_ms: f64,
    /// Chunks emitted.
    pub chunks: usize,
    /// Decoder steps run.
    pub decoder_steps: usize,
    /// True when `on_chunk` asked to stop.
    pub cancelled: bool,
}

/// Top-k sampling of one codebook from guided log-probabilities.
fn sample(logp: &[f32], temperature: f32, top_k: usize, u: f64) -> u32 {
    let mut idx: Vec<usize> = (0..logp.len()).collect();
    idx.sort_by(|&a, &b| {
        logp[b]
            .partial_cmp(&logp[a])
            .unwrap_or(std::cmp::Ordering::Equal)
    });
    if temperature <= 1e-4 {
        return idx[0] as u32;
    }
    idx.truncate(top_k.min(idx.len()));
    let m = logp[idx[0]];
    let w: Vec<f64> = idx
        .iter()
        .map(|&i| (((logp[i] - m) / temperature) as f64).exp())
        .collect();
    let sum: f64 = w.iter().sum();
    let mut acc = 0.0;
    for (j, &i) in idx.iter().enumerate() {
        acc += w[j] / sum;
        if u < acc {
            return i as u32;
        }
    }
    *idx.last().unwrap_or(&0) as u32
}

/// A 16-bit PCM mono WAV file.
pub fn encode_wav_mono16(samples: &[i16], rate: u32) -> Vec<u8> {
    let data_len = (samples.len() * 2) as u32;
    let mut w = Vec::with_capacity(44 + samples.len() * 2);
    w.extend_from_slice(b"RIFF");
    w.extend_from_slice(&(36 + data_len).to_le_bytes());
    w.extend_from_slice(b"WAVEfmt ");
    w.extend_from_slice(&16u32.to_le_bytes());
    w.extend_from_slice(&1u16.to_le_bytes());
    w.extend_from_slice(&1u16.to_le_bytes());
    w.extend_from_slice(&rate.to_le_bytes());
    w.extend_from_slice(&(rate * 2).to_le_bytes());
    w.extend_from_slice(&2u16.to_le_bytes());
    w.extend_from_slice(&16u16.to_le_bytes());
    w.extend_from_slice(b"data");
    w.extend_from_slice(&data_len.to_le_bytes());
    for s in samples {
        w.extend_from_slice(&s.to_le_bytes());
    }
    w
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stream_plan_is_validated() {
        assert!(StreamPlan::whole_clip().validate().is_ok());
        assert!(StreamPlan {
            chunk_frames: 25,
            context_frames: 50,
            lookahead_frames: 5
        }
        .validate()
        .is_ok());
        assert!(StreamPlan {
            chunk_frames: 3,
            context_frames: 0,
            lookahead_frames: 0
        }
        .validate()
        .is_err());
        assert!(StreamPlan {
            chunk_frames: 25,
            context_frames: 251,
            lookahead_frames: 0
        }
        .validate()
        .is_err());
        assert!(StreamPlan {
            chunk_frames: 25,
            context_frames: 0,
            lookahead_frames: 251
        }
        .validate()
        .is_err());
        assert_eq!(SAMPLES_PER_FRAME, 640);
    }

    #[test]
    fn a_folder_without_the_layout_is_not_accepted() {
        let d = std::env::temp_dir().join(format!("mg_empty_{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        assert!(!is_musicgen_folder(&d));
        assert_eq!(
            MusicGen::load(&d).err().as_deref(),
            Some("not-a-musicgen-folder")
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn sampling_is_greedy_at_zero_temperature_and_stays_in_top_k() {
        let lp = [-3.0f32, -0.1, -2.0, -5.0];
        assert_eq!(sample(&lp, 0.0, 4, 0.9), 1);
        for u in [0.0, 0.3, 0.6, 0.999] {
            assert!([1u32, 2].contains(&sample(&lp, 1.0, 2, u)));
        }
    }

    #[test]
    fn the_wav_header_is_exact() {
        let w = encode_wav_mono16(&[0, 1, -1, 32767], 32_000);
        assert_eq!(&w[0..4], b"RIFF");
        assert_eq!(
            u32::from_le_bytes([w[4], w[5], w[6], w[7]]) as usize,
            w.len() - 8
        );
        assert_eq!(u32::from_le_bytes([w[24], w[25], w[26], w[27]]), 32_000);
        assert_eq!(u32::from_le_bytes([w[40], w[41], w[42], w[43]]), 8);
        assert_eq!(w.len(), 44 + 8);
    }

    #[test]
    fn the_generator_is_deterministic_and_in_range() {
        let (mut a, mut b) = (Rng(5), Rng(5));
        for _ in 0..100 {
            let (x, y) = (a.unit(), b.unit());
            assert_eq!(x, y);
            assert!((0.0..1.0).contains(&x));
        }
    }

    #[test]
    #[ignore = "needs the musicgen-small weights; run through the live script"]
    fn live_generation_makes_sound() {
        let dir = std::env::var("NEXUS_MUSICGEN_DIR").expect("NEXUS_MUSICGEN_DIR");
        let t0 = std::time::Instant::now();
        let mut m = MusicGen::load(Path::new(&dir)).unwrap();
        println!("load {:?}", t0.elapsed());
        let t1 = std::time::Instant::now();
        let s = m.generate("calm piano melody", 2.0, 7, 1.0, 250).unwrap();
        println!("generate {:?} samples {}", t1.elapsed(), s.len());
        let rms = (s.iter().map(|&v| (v as f64).powi(2)).sum::<f64>() / s.len() as f64).sqrt();
        println!("rms {rms}");
        std::fs::write(
            std::env::var("NEXUS_MUSICGEN_OUT").unwrap_or("/tmp/mg_test.wav".into()),
            encode_wav_mono16(&s, SAMPLE_RATE),
        )
        .unwrap();
        assert!(s.len() >= 63_000 && rms > 100.0);
    }
}
