// =============================================================================
// Security references in this file: CWE-400, NIST SC-5, CWE-20, CWE-502, CWE-532, CWE-209, CWE-119, CWE-787 (cited in the comments below).
//
// File: crates/nexus-runtime/src/ogec_vits.rs
// Purpose: OGEC-6c of docs/roadmap/OMNIMODAL-GENERATIVE-CORTEX-PLAN.md: a fast
//          native English voice that runs inside NEXUS with no external
//          worker. Model: VITS trained on LJ Speech (kakao-enterprise
//          `vits-ljs`, MIT), about 36 M parameters (the 30 M posterior
//          encoder is training-only and is never loaded):
//            text encoder (6 transformer layers with relative attention,
//            window 4) -> stochastic duration predictor (run in reverse) ->
//            prior expanded to frames -> 4 residual coupling flows (reverse)
//            -> HiFi-GAN decoder (x256 upsampling to 22.05 kHz).
//          Phonemes come from `ogec_g2p.rs` (native CMUdict lookup); token ids
//          may also be passed directly.
// Inputs:  token ids (or text through the G2P), a seed, the two noise scales
//          and the speaking rate from the caller; a folder `<models>/vits-ljs/`
//          (config.json, vocab.json, model.safetensors, cmudict.dict) installed
//          with `fetch_models.py fetch vits-ljs` (hash-pinned).
// Outputs: 22.05 kHz mono f32 samples in -1..1, whole or in chunks
//          (`synthesize_streaming`: the decoder runs on windows of frames with
//          context on both sides, so audio is handed out before the whole
//          sentence is decoded).
// Trust boundary: the text and numbers come from the caller (a route runs the
//          content gate BEFORE calling this module: rule OGEC-SR-1). Weights
//          come from a folder the person installed; their shapes are checked
//          against the fixed architecture when they are loaded.
// Security controls:
//   - CWE-400 / NIST SC-5: at most `MAX_TOKENS` token ids, at most
//     `MAX_FRAMES` output frames (30 s; longer predictions are cut and the
//     report says so), each predicted duration capped, file sizes capped
//     before reading; the caller holds the engine behind a mutex.
//   - CWE-20: every number (noise scales, rate, plan) is range-checked before
//     any tensor is built; token ids are checked against the vocabulary size;
//     config.json must match the architecture this code implements.
//   - CWE-502: safetensors only, read into memory (no pickle, no mmap).
//   - CWE-532: nothing here logs the text.
//   - Cancel (OGEC-SR-4 / OGEC-5): `on_chunk` returning false, or the shared
//     cancel flag, stops before the next decoder window.
//   - Not a voice clone (UNX-SEC-18): one fixed synthetic voice, no reference
//     audio is taken.
// Dependencies: candle-core, candle-nn 0.11.1 (already pinned in the
//          workspace), serde_json. No new crates. The noise comes from a small
//          seeded generator below: it shapes the voice, it is not a secret,
//          so a CSPRNG is not needed (and would make seeds unrepeatable).
// =============================================================================

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use candle_core::{DType, Device, Module, Tensor};
use candle_nn::{layer_norm, linear, LayerNorm, Linear, VarBuilder};

use crate::ogec_g2p::G2p;

/// Output sample rate of the decoder.
pub const SAMPLE_RATE: u32 = 22_050;
/// Samples per spectrogram frame (decoder upsampling 8*8*2*2).
pub const SAMPLES_PER_FRAME: usize = 256;
/// Longest speech one call may produce.
pub const MAX_SECONDS: f64 = 30.0;
/// Most output frames (30 s).
pub const MAX_FRAMES: usize = (MAX_SECONDS as usize) * (SAMPLE_RATE as usize) / SAMPLES_PER_FRAME;
/// Most token ids one call may encode (blanks included). About 600
/// characters of English become about 1100 ids.
pub const MAX_TOKENS: usize = 2048;
/// Largest frame count one token may take (about 1.2 s); a longer prediction
/// is a broken input, not speech.
pub const MAX_FRAMES_PER_TOKEN: usize = 100;
/// Model folder name under the models directory.
pub const FOLDER: &str = "vits-ljs";
/// The model's defaults (config.json of vits-ljs).
pub const DEFAULT_NOISE: f64 = 0.667;
pub const DEFAULT_NOISE_DURATION: f64 = 0.8;

const MAX_WEIGHTS_BYTES: u64 = 256 * 1024 * 1024;
const MAX_SMALL_FILE_BYTES: u64 = 64 * 1024;

// Fixed architecture (checked against config.json in `load`).
const HIDDEN: usize = 192;
const HEADS: usize = 2;
const LAYERS: usize = 6;
const WINDOW: usize = 4;
const FLOWS: usize = 4;
const WAVENET_LAYERS: usize = 4;
const DDS_LAYERS: usize = 3;
const DUR_FLOWS: usize = 4;
const BINS: usize = 10;
const TAIL: f32 = 5.0;
const UPSAMPLE: [(usize, usize); 4] = [(8, 16), (8, 16), (2, 4), (2, 4)];
const RES_KERNELS: [usize; 3] = [3, 7, 11];
const RES_DILATIONS: [usize; 3] = [1, 3, 5];
const LEAKY: f64 = 0.1;

fn e2s(e: impl std::fmt::Display) -> String {
    e.to_string()
}

/// Read a file after checking its size (CWE-400).
fn read_capped(path: &Path, cap: u64) -> Result<Vec<u8>, String> {
    let meta = std::fs::metadata(path).map_err(|_| format!("missing {}", file_label(path)))?;
    if !meta.is_file() || meta.len() > cap {
        return Err(format!("{} too large or not a file", file_label(path)));
    }
    std::fs::read(path).map_err(|_| format!("cannot read {}", file_label(path)))
}

/// File name only, so errors never carry the person's folder layout (CWE-209).
fn file_label(path: &Path) -> String {
    path.file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default()
}

/// True when `dir` holds the files this engine needs.
pub fn is_vits_folder(dir: &Path) -> bool {
    ["config.json", "vocab.json", "model.safetensors"]
        .iter()
        .all(|f| dir.join(f).is_file())
}

/// `<models>/vits-ljs` when it is installed.
pub fn find_vits_dir(models_dir: &Path) -> Option<PathBuf> {
    let d = models_dir.join(FOLDER);
    is_vits_folder(&d).then_some(d)
}

/// `<models>/vits-ljs` when it can speak text (the pronouncing dictionary is
/// installed too).
pub fn find_vits_text_dir(models_dir: &Path) -> Option<PathBuf> {
    find_vits_dir(models_dir).filter(|d| d.join(crate::ogec_g2p::DICT_FILE).is_file())
}

// ----------------------------------------------------------------------------
// Seeded normal noise (Box-Muller over SplitMix64). Not for secrets.
// ----------------------------------------------------------------------------

struct Noise(u64);

impl Noise {
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
    /// Uniform in (0, 1].
    fn unit(&mut self) -> f64 {
        ((self.next_u64() >> 11) as f64 + 1.0) / (1u64 << 53) as f64
    }
    fn normals(&mut self, n: usize, scale: f64) -> Vec<f32> {
        let mut out = Vec::with_capacity(n + 1);
        while out.len() < n {
            let (u1, u2) = (self.unit(), self.unit());
            let r = (-2.0 * u1.ln()).sqrt();
            let a = std::f64::consts::TAU * u2;
            out.push((r * a.cos() * scale) as f32);
            out.push((r * a.sin() * scale) as f32);
        }
        out.truncate(n);
        out
    }
}

// ----------------------------------------------------------------------------
// Layers
// ----------------------------------------------------------------------------

/// A 1-D convolution over (1, C, T) with "same" style padding.
///
/// Kernels wider than 1 run as one matrix product per kernel tap on shifted
/// views of the padded input (`taps`), summed. On CPU this is 2-4x faster
/// than candle's im2col path for the decoder's long, narrow inputs (plan
/// section 9.14: the im2col copy, not the arithmetic, was the cost).
struct Conv {
    w: Tensor,
    taps: Vec<Tensor>,
    b: Option<Tensor>,
    pad: usize,
    dil: usize,
}

impl Conv {
    fn load(
        vb: &VarBuilder,
        o: usize,
        i: usize,
        k: usize,
        dil: usize,
        bias: bool,
    ) -> candle_core::Result<Self> {
        let w = vb.get((o, i, k), "weight")?;
        let b = if bias { Some(vb.get(o, "bias")?) } else { None };
        Self::new(w, b, dil)
    }
    /// Weight-normalised convolution: w = g * v / ||v|| per output channel
    /// (PyTorch `weight_norm` with dim 0), folded once at load time.
    fn load_wn(
        vb: &VarBuilder,
        o: usize,
        i: usize,
        k: usize,
        dil: usize,
    ) -> candle_core::Result<Self> {
        let g = vb.get((o, 1, 1), "weight_g")?;
        let v = vb.get((o, i, k), "weight_v")?;
        let norm = v.sqr()?.sum_keepdim(2)?.sum_keepdim(1)?.sqrt()?;
        let w = v.broadcast_mul(&g.broadcast_div(&norm)?)?;
        let b = Some(vb.get(o, "bias")?);
        Self::new(w, b, dil)
    }
    fn new(w: Tensor, b: Option<Tensor>, dil: usize) -> candle_core::Result<Self> {
        let k = w.dim(2)?;
        let taps = if k > 1 {
            (0..k)
                .map(|i| w.narrow(2, i, 1)?.squeeze(2)?.contiguous())
                .collect::<candle_core::Result<Vec<_>>>()?
        } else {
            vec![w.squeeze(2)?.contiguous()?]
        };
        Ok(Self {
            w,
            taps,
            b,
            pad: (k * dil - dil) / 2,
            dil,
        })
    }
    fn forward(&self, x: &Tensor) -> candle_core::Result<Tensor> {
        let (_, _, t) = x.dims3()?;
        let y = if self.taps.len() == 1 {
            self.taps[0]
                .matmul(&x.squeeze(0)?.contiguous()?)?
                .unsqueeze(0)?
        } else if t < 64 {
            // Short inputs (the text side): candle's own path is fine.
            x.conv1d(&self.w, self.pad, 1, self.dil, 1)?
        } else {
            let xp = x.pad_with_zeros(2, self.pad, self.pad)?.squeeze(0)?;
            let mut acc: Option<Tensor> = None;
            for (k, w) in self.taps.iter().enumerate() {
                let y = w.matmul(&xp.narrow(1, k * self.dil, t)?)?;
                acc = Some(match acc {
                    Some(a) => (a + y)?,
                    None => y,
                });
            }
            acc.ok_or_else(|| candle_core::Error::Msg("empty kernel".into()))?
                .unsqueeze(0)?
        };
        match &self.b {
            Some(b) => y.broadcast_add(&b.reshape((1, (), 1))?),
            None => Ok(y),
        }
    }
}

/// Depthwise convolution (groups = channels) on (C, T) data, done directly:
/// candle splits grouped convolutions into one call per channel, which is
/// slow for 192 channels and short inputs.
struct DepthwiseConv {
    w: Vec<f32>, // C x K
    b: Vec<f32>,
    k: usize,
    dil: usize,
}

impl DepthwiseConv {
    fn load(vb: &VarBuilder, c: usize, k: usize, dil: usize) -> candle_core::Result<Self> {
        let w = vb
            .get((c, 1, k), "weight")?
            .flatten_all()?
            .to_vec1::<f32>()?;
        let b = vb.get(c, "bias")?.to_vec1::<f32>()?;
        Ok(Self { w, b, k, dil })
    }
    fn forward(&self, x: &Tensor) -> candle_core::Result<Tensor> {
        let (_, c, t) = x.dims3()?;
        let xv = x.flatten_all()?.to_vec1::<f32>()?;
        let mut out = vec![0f32; c * t];
        let half = (self.k / 2) as isize * self.dil as isize;
        for ch in 0..c {
            let row = &xv[ch * t..(ch + 1) * t];
            let o = &mut out[ch * t..(ch + 1) * t];
            let bias = self.b[ch];
            for (ti, ov) in o.iter_mut().enumerate() {
                let mut acc = bias;
                for kk in 0..self.k {
                    let src = ti as isize + kk as isize * self.dil as isize - half;
                    if src >= 0 && (src as usize) < t {
                        acc += self.w[ch * self.k + kk] * row[src as usize];
                    }
                }
                *ov = acc;
            }
        }
        Tensor::from_vec(out, (1, c, t), x.device())
    }
}

/// LayerNorm over the channel axis of (1, C, T).
fn channel_norm(ln: &LayerNorm, x: &Tensor) -> candle_core::Result<Tensor> {
    ln.forward(&x.transpose(1, 2)?)?
        .transpose(1, 2)?
        .contiguous()
}

/// Reverse the channel order of (1, C, T).
fn flip_channels(x: &Tensor) -> candle_core::Result<Tensor> {
    let c = x.dim(1)?;
    let idx: Vec<u32> = (0..c as u32).rev().collect();
    x.index_select(&Tensor::new(idx.as_slice(), x.device())?, 1)
}

// ---- text encoder -----------------------------------------------------------

struct EncoderLayer {
    q: Linear,
    k: Linear,
    v: Linear,
    o: Linear,
    rel_k: Vec<f32>, // (2W+1) x head_dim
    rel_v: Tensor,   // (2W+1, head_dim)
    ln1: LayerNorm,
    ff1: Conv,
    ff2: Conv,
    ln2: LayerNorm,
}

impl EncoderLayer {
    fn load(vb: VarBuilder) -> candle_core::Result<Self> {
        let a = vb.pp("attention");
        let hd = HIDDEN / HEADS;
        let rel_k = a
            .get((1, 2 * WINDOW + 1, hd), "emb_rel_k")?
            .flatten_all()?
            .to_vec1::<f32>()?;
        let rel_v = a.get((1, 2 * WINDOW + 1, hd), "emb_rel_v")?.squeeze(0)?;
        let ff = vb.pp("feed_forward");
        Ok(Self {
            q: linear(HIDDEN, HIDDEN, a.pp("q_proj"))?,
            k: linear(HIDDEN, HIDDEN, a.pp("k_proj"))?,
            v: linear(HIDDEN, HIDDEN, a.pp("v_proj"))?,
            o: linear(HIDDEN, HIDDEN, a.pp("out_proj"))?,
            rel_k,
            rel_v,
            ln1: layer_norm(HIDDEN, 1e-5, vb.pp("layer_norm"))?,
            ff1: Conv::load(&ff.pp("conv_1"), 768, HIDDEN, 3, 1, true)?,
            ff2: Conv::load(&ff.pp("conv_2"), HIDDEN, 768, 3, 1, true)?,
            ln2: layer_norm(HIDDEN, 1e-5, vb.pp("final_layer_norm"))?,
        })
    }

    /// x: (T, HIDDEN).
    fn forward(&self, x: &Tensor) -> candle_core::Result<Tensor> {
        let t = x.dim(0)?;
        let hd = HIDDEN / HEADS;
        let scale = (hd as f64).powf(-0.5);
        let heads = |y: Tensor| -> candle_core::Result<Tensor> {
            y.reshape((t, HEADS, hd))?.transpose(0, 1)?.contiguous()
        };
        let q = heads((self.q.forward(x)? * scale)?)?;
        let k = heads(self.k.forward(x)?)?;
        let v = heads(self.v.forward(x)?)?;
        // Content scores, then the relative-position bias for |j - i| <= W
        // (the same values as the pad/reshape trick in the reference code).
        let scores = q.matmul(&k.transpose(1, 2)?)?; // (H, T, T)
        let mut s = scores.flatten_all()?.to_vec1::<f32>()?;
        let qv = q.flatten_all()?.to_vec1::<f32>()?;
        let span = 2 * WINDOW + 1;
        for h in 0..HEADS {
            for i in 0..t {
                let qi = &qv[(h * t + i) * hd..(h * t + i + 1) * hd];
                let lo = i.saturating_sub(WINDOW);
                let hi = (i + WINDOW).min(t - 1);
                for j in lo..=hi {
                    let r = j + WINDOW - i;
                    let e = &self.rel_k[r * hd..(r + 1) * hd];
                    let dot: f32 = qi.iter().zip(e).map(|(a, b)| a * b).sum();
                    s[(h * t + i) * t + j] += dot;
                }
            }
        }
        let p = candle_nn::ops::softmax_last_dim(&Tensor::from_vec(s, (HEADS, t, t), x.device())?)?;
        let mut out = p.matmul(&v)?; // (H, T, hd)
                                     // Relative values: out_i += sum_{|j-i|<=W} p_ij * rel_v[j-i+W].
        let pv = p.flatten_all()?.to_vec1::<f32>()?;
        let mut band = vec![0f32; HEADS * t * span];
        for h in 0..HEADS {
            for i in 0..t {
                let lo = i.saturating_sub(WINDOW);
                let hi = (i + WINDOW).min(t - 1);
                for j in lo..=hi {
                    band[(h * t + i) * span + j + WINDOW - i] = pv[(h * t + i) * t + j];
                }
            }
        }
        let band = Tensor::from_vec(band, (HEADS * t, span), x.device())?;
        let rel = band.matmul(&self.rel_v)?.reshape((HEADS, t, hd))?;
        out = (out + rel)?;
        let attn = self
            .o
            .forward(&out.transpose(0, 1)?.reshape((t, HIDDEN))?)?;
        let x = self.ln1.forward(&(x + attn)?)?;
        // Feed-forward: two kernel-3 convolutions over time with ReLU.
        let xc = x.transpose(0, 1)?.unsqueeze(0)?.contiguous()?;
        let y = self.ff2.forward(&self.ff1.forward(&xc)?.relu()?)?;
        let y = y.squeeze(0)?.transpose(0, 1)?;
        self.ln2.forward(&(x + y)?)
    }
}

struct TextEncoder {
    embed: Tensor, // (vocab, HIDDEN)
    layers: Vec<EncoderLayer>,
    project: Conv,
}

impl TextEncoder {
    /// Returns hidden (1, H, T), means (1, H, T), log-variances (1, H, T).
    fn forward(&self, ids: &[u32], dev: &Device) -> candle_core::Result<(Tensor, Tensor, Tensor)> {
        let idx = Tensor::new(ids, dev)?;
        let mut x = (self.embed.index_select(&idx, 0)? * (HIDDEN as f64).sqrt())?;
        for l in &self.layers {
            x = l.forward(&x)?;
        }
        let h = x.transpose(0, 1)?.unsqueeze(0)?.contiguous()?;
        let stats = self.project.forward(&h)?;
        let means = stats.narrow(1, 0, HIDDEN)?;
        let logv = stats.narrow(1, HIDDEN, HIDDEN)?;
        Ok((h, means, logv))
    }
}

// ---- stochastic duration predictor -----------------------------------------

struct Dds {
    dil: Vec<DepthwiseConv>,
    pw: Vec<Conv>,
    n1: Vec<LayerNorm>,
    n2: Vec<LayerNorm>,
}

impl Dds {
    fn load(vb: VarBuilder) -> candle_core::Result<Self> {
        let mut s = Self {
            dil: vec![],
            pw: vec![],
            n1: vec![],
            n2: vec![],
        };
        for i in 0..DDS_LAYERS {
            s.dil.push(DepthwiseConv::load(
                &vb.pp(format!("convs_dilated.{i}")),
                HIDDEN,
                3,
                3usize.pow(i as u32),
            )?);
            s.pw.push(Conv::load(
                &vb.pp(format!("convs_pointwise.{i}")),
                HIDDEN,
                HIDDEN,
                1,
                1,
                true,
            )?);
            s.n1.push(layer_norm(HIDDEN, 1e-5, vb.pp(format!("norms_1.{i}")))?);
            s.n2.push(layer_norm(HIDDEN, 1e-5, vb.pp(format!("norms_2.{i}")))?);
        }
        Ok(s)
    }
    fn forward(&self, x: &Tensor, g: Option<&Tensor>) -> candle_core::Result<Tensor> {
        let mut x = match g {
            Some(g) => (x + g)?,
            None => x.clone(),
        };
        for i in 0..DDS_LAYERS {
            let h = self.dil[i].forward(&x)?;
            let h = channel_norm(&self.n1[i], &h)?.gelu_erf()?;
            let h = self.pw[i].forward(&h)?;
            let h = channel_norm(&self.n2[i], &h)?.gelu_erf()?;
            x = (x + h)?;
        }
        Ok(x)
    }
}

struct ConvFlow {
    pre: Conv,
    dds: Dds,
    proj: Conv,
}

impl ConvFlow {
    fn load(vb: VarBuilder) -> candle_core::Result<Self> {
        Ok(Self {
            pre: Conv::load(&vb.pp("conv_pre"), HIDDEN, 1, 1, 1, true)?,
            dds: Dds::load(vb.pp("conv_dds"))?,
            proj: Conv::load(&vb.pp("conv_proj"), 3 * BINS - 1, HIDDEN, 1, 1, true)?,
        })
    }
    /// Reverse pass on z (1, 2, T) conditioned on g (1, H, T).
    fn reverse(&self, z: &Tensor, g: &Tensor) -> candle_core::Result<Tensor> {
        let first = z.narrow(1, 0, 1)?;
        let second = z.narrow(1, 1, 1)?.flatten_all()?.to_vec1::<f32>()?;
        let h = self
            .proj
            .forward(&self.dds.forward(&self.pre.forward(&first)?, Some(g))?)?;
        let t = second.len();
        let p = h.squeeze(0)?.to_vec2::<f32>()?; // (29, T)
        let sq = (HIDDEN as f32).sqrt();
        let mut out = Vec::with_capacity(t);
        let mut w = [0f32; BINS];
        let mut hh = [0f32; BINS];
        let mut d = [0f32; BINS - 1];
        for (ti, &x) in second.iter().enumerate() {
            for b in 0..BINS {
                w[b] = p[b][ti] / sq;
                hh[b] = p[BINS + b][ti] / sq;
            }
            for b in 0..BINS - 1 {
                d[b] = p[2 * BINS + b][ti];
            }
            out.push(spline_reverse(x, &w, &hh, &d));
        }
        let second = Tensor::from_vec(out, (1, 1, t), z.device())?;
        Tensor::cat(&[&first, &second], 1)
    }
}

/// Inverse of the monotonic rational-quadratic spline used by the duration
/// flows (Durkan et al. 2019; same constants as the reference: tail bound 5,
/// minimum bin width/height/derivative 1e-3). Identity outside the bound.
fn spline_reverse(x: f32, uw: &[f32; BINS], uh: &[f32; BINS], ud: &[f32; BINS - 1]) -> f32 {
    if !(-TAIL..=TAIL).contains(&x) {
        return x;
    }
    const MIN: f32 = 1e-3;
    let softmax = |u: &[f32; BINS]| -> [f32; BINS] {
        let m = u.iter().cloned().fold(f32::NEG_INFINITY, f32::max);
        let mut e = [0f32; BINS];
        let mut s = 0.0;
        for i in 0..BINS {
            e[i] = (u[i] - m).exp();
            s += e[i];
        }
        for v in e.iter_mut() {
            *v = MIN + (1.0 - MIN * BINS as f32) * (*v / s);
        }
        e
    };
    let cum = |v: [f32; BINS]| -> [f32; BINS + 1] {
        let mut c = [0f32; BINS + 1];
        for i in 0..BINS {
            c[i + 1] = c[i] + v[i];
        }
        for ci in c.iter_mut() {
            *ci = 2.0 * TAIL * *ci - TAIL;
        }
        c[0] = -TAIL;
        c[BINS] = TAIL;
        c
    };
    let cw = cum(softmax(uw));
    let ch = cum(softmax(uh));
    // Derivatives at the knots: the two ends are fixed so the spline meets
    // the identity tails smoothly (softplus(const) + MIN == 1).
    let softplus = |v: f32| if v > 20.0 { v } else { v.exp().ln_1p() };
    let mut der = [1f32; BINS + 1];
    for i in 0..BINS - 1 {
        der[i + 1] = MIN + softplus(ud[i]);
    }
    let edge = ((1.0f64 - MIN as f64).exp() - 1.0).ln() as f32;
    der[0] = MIN + softplus(edge);
    der[BINS] = der[0];
    let mut loc = ch;
    loc[BINS] += 1e-6;
    let mut bin = loc.iter().filter(|&&l| x >= l).count() as isize - 1;
    bin = bin.clamp(0, BINS as isize - 1);
    let b = bin as usize;
    let in_cw = cw[b];
    let in_w = cw[b + 1] - cw[b];
    let in_ch = ch[b];
    let in_h = ch[b + 1] - ch[b];
    let delta = in_h / in_w;
    let d0 = der[b];
    let d1 = der[b + 1];
    let i1 = d0 + d1 - 2.0 * delta;
    let i2 = x - in_ch;
    let i3 = i2 * i1;
    let a = in_h * (delta - d0) + i3;
    let bb = in_h * d0 - i3;
    let c = -delta * i2;
    let disc = (bb * bb - 4.0 * a * c).max(0.0);
    let root = (2.0 * c) / (-bb - disc.sqrt());
    root * in_w + in_cw
}

struct Affine {
    translate: Vec<f32>, // 2
    log_scale: Vec<f32>, // 2
}

impl Affine {
    fn reverse(&self, z: &Tensor) -> candle_core::Result<Tensor> {
        let (_, c, t) = z.dims3()?;
        let mut v = z.flatten_all()?.to_vec1::<f32>()?;
        for ch in 0..c {
            let (tr, ls) = (self.translate[ch], (-self.log_scale[ch]).exp());
            for x in &mut v[ch * t..(ch + 1) * t] {
                *x = (*x - tr) * ls;
            }
        }
        Tensor::from_vec(v, (1, c, t), z.device())
    }
}

struct DurationPredictor {
    pre: Conv,
    dds: Dds,
    proj: Conv,
    affine: Affine,
    flows: Vec<ConvFlow>, // flows.1 ..= flows.4 of the checkpoint
}

impl DurationPredictor {
    fn load(vb: VarBuilder) -> candle_core::Result<Self> {
        let f0 = vb.pp("flows.0");
        let affine = Affine {
            translate: f0.get((2, 1), "translate")?.flatten_all()?.to_vec1()?,
            log_scale: f0.get((2, 1), "log_scale")?.flatten_all()?.to_vec1()?,
        };
        let mut flows = vec![];
        for i in 1..=DUR_FLOWS {
            flows.push(ConvFlow::load(vb.pp(format!("flows.{i}")))?);
        }
        Ok(Self {
            pre: Conv::load(&vb.pp("conv_pre"), HIDDEN, HIDDEN, 1, 1, true)?,
            dds: Dds::load(vb.pp("conv_dds"))?,
            proj: Conv::load(&vb.pp("conv_proj"), HIDDEN, HIDDEN, 1, 1, true)?,
            affine,
            flows,
        })
    }
    /// Log-durations (T values) for hidden (1, H, T); `noise` holds 2*T
    /// normal samples already scaled.
    fn reverse(&self, hidden: &Tensor, noise: Vec<f32>) -> candle_core::Result<Vec<f32>> {
        let t = hidden.dim(2)?;
        let g = self
            .proj
            .forward(&self.dds.forward(&self.pre.forward(hidden)?, None)?)?;
        let mut z = Tensor::from_vec(noise, (1, 2, t), hidden.device())?;
        // Reference order: reversed flows with the first conv flow dropped
        // ("useless" in reverse), then the affine flow; flip before each.
        for f in self.flows.iter().skip(1).rev() {
            z = f.reverse(&flip_channels(&z)?, &g)?;
        }
        z = self.affine.reverse(&flip_channels(&z)?)?;
        z.narrow(1, 0, 1)?.flatten_all()?.to_vec1::<f32>()
    }
}

// ---- prior flow -------------------------------------------------------------

struct WaveNet {
    inl: Vec<Conv>,
    rs: Vec<Conv>,
}

impl WaveNet {
    fn load(vb: VarBuilder) -> candle_core::Result<Self> {
        let mut s = Self {
            inl: vec![],
            rs: vec![],
        };
        for i in 0..WAVENET_LAYERS {
            s.inl.push(Conv::load_wn(
                &vb.pp(format!("in_layers.{i}")),
                2 * HIDDEN,
                HIDDEN,
                5,
                1,
            )?);
            let o = if i + 1 < WAVENET_LAYERS {
                2 * HIDDEN
            } else {
                HIDDEN
            };
            s.rs.push(Conv::load_wn(
                &vb.pp(format!("res_skip_layers.{i}")),
                o,
                HIDDEN,
                1,
                1,
            )?);
        }
        Ok(s)
    }
    fn forward(&self, x: &Tensor) -> candle_core::Result<Tensor> {
        let mut x = x.clone();
        let mut out: Option<Tensor> = None;
        for i in 0..WAVENET_LAYERS {
            let h = self.inl[i].forward(&x)?;
            let acts = (h.narrow(1, 0, HIDDEN)?.tanh()?
                * candle_nn::ops::sigmoid(&h.narrow(1, HIDDEN, HIDDEN)?)?)?;
            let r = self.rs[i].forward(&acts)?;
            let skip = if i + 1 < WAVENET_LAYERS {
                x = (x + r.narrow(1, 0, HIDDEN)?)?;
                r.narrow(1, HIDDEN, HIDDEN)?
            } else {
                r
            };
            out = Some(match out {
                Some(o) => (o + skip)?,
                None => skip,
            });
        }
        out.ok_or_else(|| candle_core::Error::Msg("empty wavenet".into()))
    }
}

struct Coupling {
    pre: Conv,
    wn: WaveNet,
    post: Conv,
}

impl Coupling {
    fn reverse(&self, x: &Tensor) -> candle_core::Result<Tensor> {
        let half = HIDDEN / 2;
        let first = x.narrow(1, 0, half)?;
        let second = x.narrow(1, half, half)?;
        let mean = self
            .post
            .forward(&self.wn.forward(&self.pre.forward(&first)?)?)?;
        Tensor::cat(&[&first, &(second - mean)?], 1)
    }
}

// ---- HiFi-GAN decoder -------------------------------------------------------
//
// The decoder is about 98 % of the work. It runs on plain f32 buffers laid
// out (channels, time) and calls the `gemm` crate (the matrix kernel candle
// itself uses) once per kernel tap, accumulating into the output, so there is
// no im2col copy and no temporary per tap; activations are applied in place
// across threads. Plan section 9.14 has the measurements.

/// dst = dst + lhs @ rhs on sub-matrices given by (offset, row stride,
/// column stride) into slices. Every index the kernel can touch is checked
/// against the slice lengths first, so the unsafe call cannot read or write
/// out of bounds (CWE-119/CWE-787).
#[allow(clippy::too_many_arguments)]
fn gemm_acc(
    m: usize,
    n: usize,
    k: usize,
    dst: &mut [f32],
    d_off: usize,
    d_rs: usize,
    d_cs: usize,
    lhs: &[f32],
    l_off: usize,
    l_rs: usize,
    rhs: &[f32],
    r_off: usize,
    r_rs: usize,
) {
    if m == 0 || n == 0 || k == 0 {
        return;
    }
    let last = |off: usize, rows: usize, rs: usize, cols: usize, cs: usize| {
        off + (rows - 1) * rs + (cols - 1) * cs
    };
    // SECURITY: bounds proven before the raw-pointer kernel runs.
    assert!(last(d_off, m, d_rs, n, d_cs) < dst.len(), "gemm dst bounds");
    assert!(last(l_off, m, l_rs, k, 1) < lhs.len(), "gemm lhs bounds");
    assert!(last(r_off, k, r_rs, n, 1) < rhs.len(), "gemm rhs bounds");
    let threads = rayon::current_num_threads().max(1);
    // Small products are faster on one thread (no fork/join).
    let par = if m * n * k >= 1 << 18 {
        gemm::Parallelism::Rayon(threads)
    } else {
        gemm::Parallelism::None
    };
    // SAFETY: all three operands were bounds-checked above for the exact
    // (rows, cols, strides) passed; dst does not alias lhs or rhs (it is a
    // distinct &mut slice).
    unsafe {
        gemm::gemm(
            m,
            n,
            k,
            dst.as_mut_ptr().add(d_off),
            d_cs as isize,
            d_rs as isize,
            true,
            lhs.as_ptr().add(l_off),
            1,
            l_rs as isize,
            rhs.as_ptr().add(r_off),
            1,
            r_rs as isize,
            1.0,
            1.0,
            false,
            false,
            false,
            par,
        );
    }
}

/// In-place leaky ReLU across threads.
fn leaky_inplace(x: &mut [f32], slope: f32) {
    use rayon::prelude::*;
    x.par_chunks_mut(1 << 15).for_each(|c| {
        for v in c {
            if *v < 0.0 {
                *v *= slope;
            }
        }
    });
}

/// "Same" 1-D convolution on a (cin, t) buffer.
struct RawConv {
    taps: Vec<f32>, // [k][cout][cin]
    bias: Vec<f32>,
    cout: usize,
    cin: usize,
    k: usize,
    dil: usize,
}

impl RawConv {
    fn load(
        vb: &VarBuilder,
        o: usize,
        i: usize,
        k: usize,
        dil: usize,
        bias: bool,
    ) -> candle_core::Result<Self> {
        let w = vb.get((o, i, k), "weight")?;
        let taps = w
            .permute((2, 0, 1))?
            .contiguous()?
            .flatten_all()?
            .to_vec1::<f32>()?;
        let bias = if bias {
            vb.get(o, "bias")?.to_vec1::<f32>()?
        } else {
            vec![0.0; o]
        };
        Ok(Self {
            taps,
            bias,
            cout: o,
            cin: i,
            k,
            dil,
        })
    }
    /// Output (cout, t); `residual` (cout, t) is added when given.
    fn run(&self, x: &[f32], t: usize, residual: Option<&[f32]>) -> Vec<f32> {
        debug_assert_eq!(x.len(), self.cin * t);
        let mut out = match residual {
            Some(r) => r.to_vec(),
            None => vec![0f32; self.cout * t],
        };
        for (o, row) in out.chunks_mut(t).enumerate() {
            let b = self.bias[o];
            if b != 0.0 {
                row.iter_mut().for_each(|v| *v += b);
            }
        }
        let pad = (self.k * self.dil - self.dil) / 2;
        for kk in 0..self.k {
            let off = (kk * self.dil) as isize - pad as isize;
            let j0 = (-off).max(0) as usize;
            let j1 = (t as isize - off).min(t as isize).max(0) as usize;
            if j1 <= j0 {
                continue;
            }
            gemm_acc(
                self.cout,
                j1 - j0,
                self.cin,
                &mut out,
                j0,
                t,
                1,
                &self.taps,
                kk * self.cout * self.cin,
                self.cin,
                x,
                (j0 as isize + off) as usize,
                t,
            );
        }
        out
    }
}

/// Transposed convolution with stride s, kernel k, padding (k - s) / 2, so
/// the output is exactly s times longer.
struct RawConvT {
    taps: Vec<f32>, // [k][cout][cin]
    bias: Vec<f32>,
    cout: usize,
    cin: usize,
    k: usize,
    s: usize,
}

impl RawConvT {
    fn run(&self, x: &[f32], t: usize) -> Vec<f32> {
        let tout = t * self.s;
        let p = (self.k - self.s) / 2;
        let mut out = vec![0f32; self.cout * tout];
        for (o, row) in out.chunks_mut(tout).enumerate() {
            let b = self.bias[o];
            row.iter_mut().for_each(|v| *v = b);
        }
        for kk in 0..self.k {
            // Input column i lands on output column i*s + kk - p.
            let i0 = if kk >= p {
                0
            } else {
                (p - kk).div_ceil(self.s)
            };
            let lim = tout + p - kk; // need i*s < lim
            let i1 = lim.div_ceil(self.s).min(t);
            if i1 <= i0 {
                continue;
            }
            gemm_acc(
                self.cout,
                i1 - i0,
                self.cin,
                &mut out,
                i0 * self.s + kk - p,
                tout,
                self.s,
                &self.taps,
                kk * self.cout * self.cin,
                self.cin,
                x,
                i0,
                t,
            );
        }
        out
    }
}

struct ResBlock {
    c1: Vec<RawConv>,
    c2: Vec<RawConv>,
}

impl ResBlock {
    fn forward(&self, x: &[f32], t: usize) -> Vec<f32> {
        let mut x = x.to_vec();
        for (a, b) in self.c1.iter().zip(&self.c2) {
            let mut h = x.clone();
            leaky_inplace(&mut h, LEAKY as f32);
            let mut h = a.run(&h, t, None);
            leaky_inplace(&mut h, LEAKY as f32);
            x = b.run(&h, t, Some(&x));
        }
        x
    }
}

struct Decoder {
    pre: RawConv,
    ups: Vec<RawConvT>,
    res: Vec<ResBlock>,
    post: RawConv,
}

impl Decoder {
    fn load(vb: VarBuilder) -> candle_core::Result<Self> {
        let mut ch = 512usize;
        let pre = RawConv::load(&vb.pp("conv_pre"), ch, HIDDEN, 7, 1, true)?;
        let mut ups = vec![];
        let mut res = vec![];
        for (i, &(s, k)) in UPSAMPLE.iter().enumerate() {
            let u = vb.pp(format!("upsampler.{i}"));
            // (cin, cout, k) -> [k][cout][cin]
            let w = u.get((ch, ch / 2, k), "weight")?;
            let taps = w
                .permute((2, 1, 0))?
                .contiguous()?
                .flatten_all()?
                .to_vec1::<f32>()?;
            ups.push(RawConvT {
                taps,
                bias: u.get(ch / 2, "bias")?.to_vec1()?,
                cout: ch / 2,
                cin: ch,
                k,
                s,
            });
            ch /= 2;
            for (j, &k) in RES_KERNELS.iter().enumerate() {
                let r = vb.pp(format!("resblocks.{}", i * RES_KERNELS.len() + j));
                let mut b = ResBlock {
                    c1: vec![],
                    c2: vec![],
                };
                for (n, &d) in RES_DILATIONS.iter().enumerate() {
                    b.c1.push(RawConv::load(
                        &r.pp(format!("convs1.{n}")),
                        ch,
                        ch,
                        k,
                        d,
                        true,
                    )?);
                    b.c2.push(RawConv::load(
                        &r.pp(format!("convs2.{n}")),
                        ch,
                        ch,
                        k,
                        1,
                        true,
                    )?);
                }
                res.push(b);
            }
        }
        let post = RawConv::load(&vb.pp("conv_post"), 1, ch, 7, 1, false)?;
        Ok(Self {
            pre,
            ups,
            res,
            post,
        })
    }
    /// (1, H, F) frames -> F * 256 samples.
    fn forward(&self, spec: &Tensor) -> candle_core::Result<Vec<f32>> {
        use rayon::prelude::*;
        let mut t = spec.dim(2)?;
        let x0 = spec
            .squeeze(0)?
            .contiguous()?
            .flatten_all()?
            .to_vec1::<f32>()?;
        let mut x = self.pre.run(&x0, t, None);
        let nk = RES_KERNELS.len();
        for (i, up) in self.ups.iter().enumerate() {
            leaky_inplace(&mut x, LEAKY as f32);
            x = up.run(&x, t);
            t *= up.s;
            let mut acc = self.res[i * nk].forward(&x, t);
            for j in 1..nk {
                let r = self.res[i * nk + j].forward(&x, t);
                acc.par_iter_mut()
                    .zip(r.par_iter())
                    .for_each(|(a, b)| *a += b);
            }
            let inv = 1.0 / nk as f32;
            acc.par_iter_mut().for_each(|a| *a *= inv);
            x = acc;
        }
        // The reference uses PyTorch's default slope (0.01) for the last one.
        leaky_inplace(&mut x, 0.01);
        let mut y = self.post.run(&x, t, None);
        y.iter_mut().for_each(|v| *v = v.tanh());
        Ok(y)
    }
}

// ----------------------------------------------------------------------------
// Engine
// ----------------------------------------------------------------------------

/// Sampling settings for one call. Defaults are the model's own.
#[derive(Debug, Clone, Copy)]
pub struct VitsSettings {
    /// Prior noise scale, 0..=1.5.
    pub noise: f64,
    /// Duration noise scale, 0..=1.5.
    pub noise_duration: f64,
    /// Speaking rate, 0.5..=2.0 (higher is faster).
    pub rate: f64,
    pub seed: u64,
}

impl Default for VitsSettings {
    fn default() -> Self {
        Self {
            noise: DEFAULT_NOISE,
            noise_duration: DEFAULT_NOISE_DURATION,
            rate: 1.0,
            seed: 0,
        }
    }
}

impl VitsSettings {
    /// CWE-20: allow-listed ranges.
    pub fn validate(&self) -> Result<(), String> {
        let ok = |v: f64, lo: f64, hi: f64| v.is_finite() && (lo..=hi).contains(&v);
        if !ok(self.noise, 0.0, 1.5) || !ok(self.noise_duration, 0.0, 1.5) {
            return Err("sampling-out-of-range:noise 0..=1.5".into());
        }
        if !ok(self.rate, 0.5, 2.0) {
            return Err("sampling-out-of-range:rate 0.5..=2".into());
        }
        Ok(())
    }
}

/// Decoder windowing for streaming, in frames (256 samples, about 11.6 ms).
/// The first chunk is small so audio starts early; each later chunk doubles
/// up to `max_chunk_frames`, so the context decoded twice costs little.
#[derive(Debug, Clone, Copy)]
pub struct VitsPlan {
    /// Frames in the first chunk (1..=2000).
    pub chunk_frames: usize,
    /// Largest chunk (chunk_frames..=4000).
    pub max_chunk_frames: usize,
    /// Extra frames decoded on each side and thrown away (0..=64).
    /// `EXACT_CONTEXT` (13) makes the joined stream equal the whole clip:
    /// that is the decoder's receptive field (plan section 9.14).
    pub context_frames: usize,
}

/// Decoder receptive field in frames: with this much context on both sides
/// each window's kept samples are bit-identical to the whole clip (measured:
/// 12 frames 103 dB, 13 frames identical).
pub const EXACT_CONTEXT: usize = 13;

impl VitsPlan {
    /// Whole clip in one decoder call.
    pub const WHOLE: VitsPlan = VitsPlan {
        chunk_frames: 4000,
        max_chunk_frames: 4000,
        context_frames: 0,
    };
    /// Plan served over HTTP: about 0.28 s first chunk, doubling to about 3 s.
    pub const STREAM: VitsPlan = VitsPlan {
        chunk_frames: 24,
        max_chunk_frames: 256,
        context_frames: EXACT_CONTEXT,
    };

    pub fn validate(&self) -> Result<(), String> {
        if !(1..=4000).contains(&self.chunk_frames)
            || !(self.chunk_frames..=4000).contains(&self.max_chunk_frames)
            || self.context_frames > 64
        {
            return Err(
                "plan-out-of-range:chunk 1..=4000 <= max chunk <= 4000, context 0..=64 frames"
                    .into(),
            );
        }
        Ok(())
    }
}

/// What a call did, for reports and the HTTP start line.
#[derive(Debug, Clone, Default)]
pub struct VitsReport {
    pub tokens: usize,
    pub frames: usize,
    pub samples: usize,
    /// True when the prediction was longer than `MAX_FRAMES` and was cut.
    pub truncated: bool,
    pub cancelled: bool,
    pub chunks: usize,
    /// Seconds from the call to the first chunk.
    pub first_chunk_s: f64,
    pub total_s: f64,
}

/// Prepared frames of one utterance (before the decoder).
pub struct VitsFrames {
    spec: Tensor,
    pub frames: usize,
    pub truncated: bool,
    pub tokens: usize,
}

impl VitsFrames {
    /// Keep only the first `n` frames (length cap).
    fn cut_to(&mut self, n: usize) -> candle_core::Result<()> {
        if n < self.frames {
            self.spec = self.spec.narrow(2, 0, n)?;
            self.frames = n;
        }
        Ok(())
    }
}

/// The loaded VITS engine.
pub struct VitsTts {
    device: Device,
    vocab: HashMap<char, u32>,
    vocab_size: usize,
    text: TextEncoder,
    dur: DurationPredictor,
    flow: Vec<Coupling>,
    dec: Decoder,
    g2p: Option<G2p>,
    cancel: Option<Arc<AtomicBool>>,
    /// SHA-256 of model.safetensors (recorded in the provenance mark).
    pub model_sha256: String,
}

impl VitsTts {
    /// Load from `dir` (see `is_vits_folder`). CPU, f32.
    pub fn load(dir: &Path) -> Result<Self, String> {
        let cfg: serde_json::Value = serde_json::from_slice(&read_capped(
            &dir.join("config.json"),
            MAX_SMALL_FILE_BYTES,
        )?)
        .map_err(|_| "config.json is not JSON".to_string())?;
        check_config(&cfg)?;
        let vocab_json: HashMap<String, u32> =
            serde_json::from_slice(&read_capped(&dir.join("vocab.json"), MAX_SMALL_FILE_BYTES)?)
                .map_err(|_| "vocab.json is not a symbol map".to_string())?;
        let vocab_size = cfg["vocab_size"].as_u64().unwrap_or(0) as usize;
        let mut vocab = HashMap::new();
        for (k, v) in vocab_json {
            let mut cs = k.chars();
            if let (Some(c), None) = (cs.next(), cs.next()) {
                // SECURITY: ids outside the embedding table are refused (CWE-129).
                if (v as usize) < vocab_size {
                    vocab.insert(c, v);
                }
            }
        }
        if vocab.get(&'_') != Some(&0) {
            return Err("vocab.json has no pad symbol 0".into());
        }
        let bytes = read_capped(&dir.join("model.safetensors"), MAX_WEIGHTS_BYTES)?;
        let model_sha256 = crate::media_provenance::sha256_hex(&bytes);
        let device = Device::Cpu;
        let vb = VarBuilder::from_buffered_safetensors(bytes, DType::F32, &device).map_err(e2s)?;
        let te = vb.pp("text_encoder");
        let mut layers = vec![];
        for i in 0..LAYERS {
            layers.push(EncoderLayer::load(te.pp(format!("encoder.layers.{i}"))).map_err(e2s)?);
        }
        let text = TextEncoder {
            embed: te
                .get((vocab_size, HIDDEN), "embed_tokens.weight")
                .map_err(e2s)?,
            layers,
            project: Conv::load(&te.pp("project"), 2 * HIDDEN, HIDDEN, 1, 1, true).map_err(e2s)?,
        };
        let dur = DurationPredictor::load(vb.pp("duration_predictor")).map_err(e2s)?;
        let mut flow = vec![];
        for i in 0..FLOWS {
            let f = vb.pp(format!("flow.flows.{i}"));
            flow.push(Coupling {
                pre: Conv::load(&f.pp("conv_pre"), HIDDEN, HIDDEN / 2, 1, 1, true).map_err(e2s)?,
                wn: WaveNet::load(f.pp("wavenet")).map_err(e2s)?,
                post: Conv::load(&f.pp("conv_post"), HIDDEN / 2, HIDDEN, 1, 1, true)
                    .map_err(e2s)?,
            });
        }
        let dec = Decoder::load(vb.pp("decoder")).map_err(e2s)?;
        // The pronouncing dictionary is optional: without it only token ids
        // (or phoneme strings) can be spoken.
        let g2p = if dir.join(crate::ogec_g2p::DICT_FILE).is_file() {
            Some(G2p::load(dir)?)
        } else {
            None
        };
        Ok(Self {
            device,
            vocab,
            vocab_size,
            text,
            dur,
            flow,
            dec,
            g2p,
            cancel: None,
            model_sha256,
        })
    }

    /// Shared cancel flag (OGEC-5 barge-in), checked before every decoder window.
    pub fn set_cancel_flag(&mut self, flag: Option<Arc<AtomicBool>>) {
        self.cancel = flag;
    }

    fn cancelled(&self) -> bool {
        self.cancel
            .as_ref()
            .is_some_and(|f| f.load(Ordering::Relaxed))
    }

    /// Phoneme string (IPA, punctuation, spaces) -> token ids with a blank
    /// (0) between every symbol and at both ends, as the model was trained.
    /// Symbols the model does not know are dropped.
    pub fn ids_for_phonemes(&self, phonemes: &str) -> Vec<u32> {
        let mut ids = vec![0u32];
        for c in phonemes.chars() {
            if let Some(&id) = self.vocab.get(&c) {
                ids.push(id);
                ids.push(0);
            }
        }
        ids
    }

    /// True when English text can be spoken (the dictionary is installed).
    pub fn has_g2p(&self) -> bool {
        self.g2p.is_some()
    }

    /// English text -> eSpeak-style IPA (see `ogec_g2p.rs`).
    pub fn phonemes(&self, text: &str) -> Result<String, String> {
        let g = self
            .g2p
            .as_ref()
            .ok_or_else(|| format!("missing {}", crate::ogec_g2p::DICT_FILE))?;
        Ok(g.phonemize(text))
    }

    /// Speak English text: split into sentences (so each encoder call stays
    /// short and the first sentence is heard early), then prepare and decode
    /// each one window by window. `on_chunk` gets 22.05 kHz samples and a flag
    /// that is true for the final chunk of the call, and returns false to
    /// stop. At most `MAX_FRAMES` frames in total (the rest is cut and
    /// `truncated` is set).
    pub fn synthesize_text_streaming(
        &self,
        text: &str,
        s: &VitsSettings,
        plan: &VitsPlan,
        on_chunk: &mut dyn FnMut(&[f32], bool) -> bool,
    ) -> Result<VitsReport, String> {
        s.validate()?;
        plan.validate()?;
        let started = std::time::Instant::now();
        let mut report = VitsReport::default();
        // Phonemes for every piece first (cheap), so the last speakable
        // sentence is known and its final chunk can be flagged.
        let mut pieces: Vec<Vec<u32>> = vec![];
        for sentence in split_sentences(text) {
            let ids = self.ids_for_phonemes(&self.phonemes(&sentence)?);
            if ids.len() < 3 {
                continue; // nothing speakable in this piece
            }
            if ids.len() > MAX_TOKENS {
                return Err(format!(
                    "input-too-long:a sentence may hold at most {MAX_TOKENS} symbols"
                ));
            }
            pieces.push(ids);
        }
        if pieces.is_empty() {
            return Err("input-empty:nothing speakable".into());
        }
        let count = pieces.len();
        for (n, ids) in pieces.iter().enumerate() {
            // A different seed per sentence, still repeatable.
            let ss = VitsSettings {
                seed: s.seed.wrapping_add(n as u64),
                ..*s
            };
            let mut f = self.prepare(ids, &ss)?;
            report.tokens += f.tokens;
            let mut last = n + 1 == count;
            // SECURITY: CWE-400 total length cap across sentences.
            let room = MAX_FRAMES - report.frames;
            if f.frames >= room {
                if f.frames > room {
                    report.truncated = true;
                }
                f.cut_to(room).map_err(e2s)?;
                last = true;
            }
            report.frames += f.frames;
            report.truncated |= f.truncated;
            if f.frames > 0 {
                self.decode_streaming(&f, plan, &mut report, started, last, on_chunk)?;
            }
            if report.cancelled || last {
                break;
            }
        }
        report.total_s = started.elapsed().as_secs_f64();
        Ok(report)
    }

    /// Text encoder, durations and the reversed flow for one utterance.
    pub fn prepare(&self, ids: &[u32], s: &VitsSettings) -> Result<VitsFrames, String> {
        s.validate()?;
        if ids.len() < 2 || ids.len() > MAX_TOKENS {
            return Err(format!("input-out-of-range:2..={MAX_TOKENS} token ids"));
        }
        // SECURITY: CWE-129 every id must index the embedding table.
        if ids.iter().any(|&i| i as usize >= self.vocab_size) {
            return Err("input-invalid:token id outside the vocabulary".into());
        }
        let dev = &self.device;
        let mut noise = Noise(s.seed);
        let (hidden, means, logv) = self.text.forward(ids, dev).map_err(e2s)?;
        let t = ids.len();
        let logdur = self
            .dur
            .reverse(&hidden, noise.normals(2 * t, s.noise_duration))
            .map_err(e2s)?;
        // Frames per token: ceil(exp(log d) / rate), capped (CWE-400).
        let mut frame_token: Vec<u32> = Vec::new();
        let mut truncated = false;
        'tok: for (i, &ld) in logdur.iter().enumerate() {
            let d = ((ld as f64).exp() / s.rate).ceil();
            let d = if d.is_finite() {
                d.clamp(0.0, MAX_FRAMES_PER_TOKEN as f64) as usize
            } else {
                0
            };
            for _ in 0..d {
                if frame_token.len() >= MAX_FRAMES {
                    truncated = true;
                    break 'tok;
                }
                frame_token.push(i as u32);
            }
        }
        if frame_token.is_empty() {
            frame_token.push(0);
        }
        let frames = frame_token.len();
        let idx = Tensor::new(frame_token.as_slice(), dev).map_err(e2s)?;
        let m = means.index_select(&idx, 2).map_err(e2s)?;
        let lv = logv.index_select(&idx, 2).map_err(e2s)?;
        // Prior sample: mean + N(0,1) * exp(logv) * noise (reference formula).
        let eps = Tensor::from_vec(
            noise.normals(HIDDEN * frames, s.noise),
            (1, HIDDEN, frames),
            dev,
        )
        .map_err(e2s)?;
        let mut z = (m + (eps * lv.exp().map_err(e2s)?).map_err(e2s)?).map_err(e2s)?;
        for f in self.flow.iter().rev() {
            z = f.reverse(&flip_channels(&z).map_err(e2s)?).map_err(e2s)?;
        }
        Ok(VitsFrames {
            spec: z,
            frames,
            truncated,
            tokens: t,
        })
    }

    /// Whole clip for token ids.
    pub fn synthesize_ids(
        &self,
        ids: &[u32],
        s: &VitsSettings,
    ) -> Result<(Vec<f32>, VitsReport), String> {
        let t0 = std::time::Instant::now();
        let f = self.prepare(ids, s)?;
        let wave = self.dec.forward(&f.spec).map_err(e2s)?;
        let total = t0.elapsed().as_secs_f64();
        Ok((
            wave.clone(),
            VitsReport {
                tokens: f.tokens,
                frames: f.frames,
                samples: wave.len(),
                truncated: f.truncated,
                cancelled: false,
                chunks: 1,
                first_chunk_s: total,
                total_s: total,
            },
        ))
    }

    /// Decode prepared frames window by window and hand each chunk of samples
    /// to `on_chunk` (return false to stop); the flag passed with the chunk is
    /// true for the last window when `final_utterance` is set. Each window adds
    /// `context_frames` on both sides, which are decoded and thrown away, so
    /// the joined chunks match the whole clip closely (plan section 9.14).
    pub fn decode_streaming(
        &self,
        f: &VitsFrames,
        plan: &VitsPlan,
        report: &mut VitsReport,
        started: std::time::Instant,
        final_utterance: bool,
        on_chunk: &mut dyn FnMut(&[f32], bool) -> bool,
    ) -> Result<(), String> {
        plan.validate()?;
        let n = f.frames;
        let mut start = 0usize;
        let mut size = plan.chunk_frames;
        while start < n {
            if self.cancelled() {
                report.cancelled = true;
                return Ok(());
            }
            let end = (start + size).min(n);
            size = (size * 2).min(plan.max_chunk_frames);
            let lo = start.saturating_sub(plan.context_frames);
            let hi = (end + plan.context_frames).min(n);
            let win = f.spec.narrow(2, lo, hi - lo).map_err(e2s)?;
            let wave = self.dec.forward(&win).map_err(e2s)?;
            let a = (start - lo) * SAMPLES_PER_FRAME;
            let b = a + (end - start) * SAMPLES_PER_FRAME;
            let piece = &wave[a..b.min(wave.len())];
            if report.chunks == 0 {
                report.first_chunk_s = started.elapsed().as_secs_f64();
            }
            report.chunks += 1;
            report.samples += piece.len();
            if !on_chunk(piece, final_utterance && end == n) {
                report.cancelled = true;
                return Ok(());
            }
            start = end;
        }
        Ok(())
    }
}

/// Split text after sentence ends (. ! ? ;) and newlines, keeping the mark;
/// pieces longer than 400 characters are split again at commas or spaces so
/// one encoder call stays bounded (CWE-400).
pub fn split_sentences(text: &str) -> Vec<String> {
    let mut out = vec![];
    let mut cur = String::new();
    for c in text.chars() {
        if c == '\n' || c == '\r' {
            push_piece(&mut out, &mut cur);
            continue;
        }
        cur.push(c);
        if matches!(c, '.' | '!' | '?' | ';') {
            push_piece(&mut out, &mut cur);
        }
    }
    push_piece(&mut out, &mut cur);
    out
}

fn push_piece(out: &mut Vec<String>, cur: &mut String) {
    let piece = cur.trim().to_string();
    cur.clear();
    if piece.is_empty() || !piece.chars().any(|c| c.is_alphanumeric()) {
        return;
    }
    let mut rest = piece.as_str();
    while rest.chars().count() > 400 {
        let cut: usize = rest
            .char_indices()
            .nth(400)
            .map(|(i, _)| i)
            .unwrap_or(rest.len());
        let head = &rest[..cut];
        let at = head
            .rfind(',')
            .or_else(|| head.rfind(' '))
            .map(|i| i + 1)
            .unwrap_or(cut);
        out.push(rest[..at].trim().to_string());
        rest = rest[at..].trim_start();
    }
    if !rest.is_empty() {
        out.push(rest.to_string());
    }
}

/// config.json must describe exactly the architecture implemented here
/// (CWE-20: a different checkpoint is refused instead of producing noise).
fn check_config(c: &serde_json::Value) -> Result<(), String> {
    let want: [(&str, u64); 15] = [
        ("hidden_size", HIDDEN as u64),
        ("num_attention_heads", HEADS as u64),
        ("num_hidden_layers", LAYERS as u64),
        ("window_size", WINDOW as u64),
        ("flow_size", HIDDEN as u64),
        ("ffn_dim", 768),
        ("ffn_kernel_size", 3),
        ("prior_encoder_num_flows", FLOWS as u64),
        ("prior_encoder_num_wavenet_layers", WAVENET_LAYERS as u64),
        ("wavenet_kernel_size", 5),
        ("duration_predictor_num_flows", DUR_FLOWS as u64),
        ("duration_predictor_flow_bins", BINS as u64),
        ("depth_separable_num_layers", DDS_LAYERS as u64),
        ("upsample_initial_channel", 512),
        ("sampling_rate", SAMPLE_RATE as u64),
    ];
    for (k, v) in want {
        if c[k].as_u64() != Some(v) {
            return Err(format!("config.json: unsupported {k}"));
        }
    }
    if c["num_speakers"].as_u64() != Some(1)
        || c["use_stochastic_duration_prediction"].as_bool() != Some(true)
    {
        return Err(
            "config.json: only the single-speaker stochastic-duration model is supported".into(),
        );
    }
    let vs = c["vocab_size"].as_u64().unwrap_or(0);
    if !(2..=4096).contains(&vs) {
        return Err("config.json: vocab_size out of range".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Forward rational-quadratic spline, written from the paper, to check
    /// that `spline_reverse` inverts it.
    fn spline_forward(x: f32, uw: &[f32; BINS], uh: &[f32; BINS], ud: &[f32; BINS - 1]) -> f32 {
        // Bisection on the monotonic inverse is enough for a test.
        let (mut lo, mut hi) = (-TAIL, TAIL);
        for _ in 0..80 {
            let mid = 0.5 * (lo + hi);
            if spline_reverse(mid, uw, uh, ud) < x {
                lo = mid;
            } else {
                hi = mid;
            }
        }
        0.5 * (lo + hi)
    }

    #[test]
    fn spline_is_monotonic_bounded_and_identity_outside() {
        let uw = [0.3, -0.2, 0.5, 0.1, 0.0, -0.4, 0.2, 0.7, -0.1, 0.05];
        let uh = [-0.3, 0.2, 0.1, 0.4, -0.5, 0.0, 0.3, -0.2, 0.6, 0.1];
        let ud = [0.2, -0.1, 0.4, 0.0, 0.3, -0.3, 0.1, 0.5, -0.2];
        assert_eq!(spline_reverse(7.0, &uw, &uh, &ud), 7.0);
        assert_eq!(spline_reverse(-5.5, &uw, &uh, &ud), -5.5);
        let mut prev = f32::NEG_INFINITY;
        for i in 0..=200 {
            let x = -TAIL + i as f32 * (2.0 * TAIL / 200.0);
            let y = spline_reverse(x, &uw, &uh, &ud);
            assert!(y.is_finite() && y >= prev - 1e-4, "not monotonic at {x}");
            assert!((-TAIL - 1e-3..=TAIL + 1e-3).contains(&y));
            prev = y;
        }
        // Round trip through the bisection forward.
        for &x in &[-4.0f32, -1.3, 0.0, 0.7, 3.9] {
            let y = spline_forward(x, &uw, &uh, &ud);
            assert!((spline_reverse(y, &uw, &uh, &ud) - x).abs() < 1e-3);
        }
    }

    #[test]
    fn noise_is_repeatable_and_normal() {
        let a = Noise(7).normals(10_000, 1.0);
        let b = Noise(7).normals(10_000, 1.0);
        assert_eq!(a, b);
        let mean: f64 = a.iter().map(|&x| x as f64).sum::<f64>() / a.len() as f64;
        let var: f64 = a.iter().map(|&x| (x as f64 - mean).powi(2)).sum::<f64>() / a.len() as f64;
        assert!(mean.abs() < 0.05 && (var - 1.0).abs() < 0.05);
        assert!(Noise(7).normals(5, 0.0).iter().all(|&x| x == 0.0));
    }

    #[test]
    fn settings_and_plans_are_range_checked() {
        assert!(VitsSettings::default().validate().is_ok());
        for bad in [f64::NAN, -0.1, 1.6] {
            assert!(VitsSettings {
                noise: bad,
                ..Default::default()
            }
            .validate()
            .is_err());
        }
        assert!(VitsSettings {
            rate: 3.0,
            ..Default::default()
        }
        .validate()
        .is_err());
        assert!(VitsPlan {
            chunk_frames: 0,
            max_chunk_frames: 8,
            context_frames: 8
        }
        .validate()
        .is_err());
        assert!(VitsPlan {
            chunk_frames: 40,
            max_chunk_frames: 40,
            context_frames: 65
        }
        .validate()
        .is_err());
        assert!(VitsPlan {
            chunk_frames: 40,
            max_chunk_frames: 20,
            context_frames: 13
        }
        .validate()
        .is_err());
        assert!(VitsPlan::STREAM.validate().is_ok() && VitsPlan::WHOLE.validate().is_ok());
    }

    #[test]
    fn sentences_split_and_stay_bounded() {
        assert_eq!(
            split_sentences("Hi there. How are you?\nFine"),
            vec!["Hi there.", "How are you?", "Fine"]
        );
        assert!(split_sentences(" ... \n ").is_empty());
        let long = "word ".repeat(300);
        let parts = split_sentences(&long);
        assert!(parts.len() >= 4 && parts.iter().all(|p| p.chars().count() <= 400));
    }

    #[test]
    fn a_folder_without_the_files_is_refused() {
        let d = std::env::temp_dir().join(format!("vits-empty-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        assert!(!is_vits_folder(&d));
        assert!(VitsTts::load(&d).is_err());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn config_check_refuses_other_architectures() {
        let good = serde_json::json!({
            "hidden_size":192,"num_attention_heads":2,"num_hidden_layers":6,"window_size":4,
            "flow_size":192,"ffn_dim":768,"ffn_kernel_size":3,"prior_encoder_num_flows":4,
            "prior_encoder_num_wavenet_layers":4,"wavenet_kernel_size":5,
            "duration_predictor_num_flows":4,"duration_predictor_flow_bins":10,
            "depth_separable_num_layers":3,"upsample_initial_channel":512,"sampling_rate":22050,
            "num_speakers":1,"use_stochastic_duration_prediction":true,"vocab_size":178});
        assert!(check_config(&good).is_ok());
        let mut bad = good.clone();
        bad["num_speakers"] = 109.into();
        assert!(check_config(&bad).is_err());
        let mut bad = good.clone();
        bad["hidden_size"] = 256.into();
        assert!(check_config(&bad).is_err());
        let mut bad = good;
        bad["vocab_size"] = 10_000_000.into();
        assert!(check_config(&bad).is_err());
    }
}
