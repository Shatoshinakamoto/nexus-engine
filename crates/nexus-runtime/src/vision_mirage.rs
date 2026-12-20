// =============================================================================
// Security references in this file: CWE-400, CWE-20, CWE-1284, CWE-22, CWE-59, CWE-502, CWE-209 (cited in the comments below).
//
// File: crates/nexus-runtime/src/vision_mirage.rs
// Purpose: NEXUS-native CPU implementation of the Mirage vision model (Cactus Compute, released 2026-11-06 under
//          Apache-2.0, https://huggingface.co/Cactus-Compute/mirage). It runs the published weights
//          (`mirage.safetensors`) without Cactus's engine and returns, in one encoder pass, the object proposals
//          (box + detection score), the text regions and the strings read from them (CTC reader), in the same
//          0..1000 box convention as the official engine.
//
//          This is a clean-room reimplementation written from the public forward-pass maths in the Mirage release
//          post and its companion articles (HConvGLU, OCR decoding, instance masks); no Cactus source code is
//          copied. Details the maths leaves open were pinned by comparing against Cactus's own engine on the same
//          images (see docs/features/mirage-vision.md, "Test evidence"): 2-D RoPE pairs (r, r+16) with row
//          positions on the first eight pairs, symmetric conv padding, and the OCR alphabet order stored in the
//          released `.cact`.
//
//          Implemented: letterbox, conv stem, 16 body blocks (gated 3x3 mixing + HConvGLU + GRN), 12 attention
//          blocks (GQA, 2-D RoPE, 4 registers, HConvGLU), gated level memory, feature-pyramid neck, the object /
//          text centre detector, and the windowed CTC text reader. Weights of the matrices that the released model
//          keeps in 2 bits are fake-quantised with the same CQ scheme (`vision_mirage_cq.rs`) by default so the
//          numbers match the deployed model (`Precision::Deploy2Bit`); `Precision::Float` runs the f32 source.
//          NOT implemented yet: the mask head, the 8-layer language decoder (object names, scene, relations,
//          forms). Objects therefore come back unnamed; see the feature page for the plan.
//
// Inputs:  a model folder (config.json + mirage.safetensors) chosen by the operator; decoded RGB images (untrusted).
// Outputs: `MirageResult` (serde-serialisable).
// Trust boundary: the image and the weight file are untrusted input.
// Security controls:
//   - CWE-400: weight file size cap; image side caps (decoder) and 512 px canvas; at most 64 objects, 32 text lines,
//     `MAX_STRIP` pixels of text strip per line; reader runs window by window (bounded activations).
//   - CWE-20 / CWE-1284: config.json must declare model_type "mirage" and the exact geometry this code implements;
//     every tensor's shape is checked against the expected shape before use (a wrong file is refused, never run).
//   - CWE-22 / CWE-59: the weight file is opened by a fixed name inside the folder; symlinks are refused.
//   - CWE-502: safetensors only (no pickle).
//   - CWE-209: errors are fixed codes without paths.
// Dependencies: rayon (parallel rows), serde/serde_json, half (via the CQ codec) - all already in the workspace.
// Licence: this file is NEXUS code (MIT OR Apache-2.0). The Mirage weights stay under Cactus Compute's Apache-2.0
//          licence; see NOTICE and third_party/licenses/cactus-mirage.md.
// =============================================================================

use std::collections::HashMap;
use std::path::Path;

use rayon::prelude::*;

use crate::image_codec::Rgb;
use crate::vision_mirage_cq::cq2_kernel_in_out;

/// Largest weight file read (the f32 release is 216 MB).
pub const MAX_MIRAGE_BYTES: u64 = 400_000_000;
/// Object proposals kept per image (same limit as the official engine).
pub const MAX_OBJECTS: usize = 64;
/// Text proposals kept per image.
pub const MAX_TEXT: usize = 32;
/// Longest resized text strip read, in pixels (about 45 reader windows).
pub const MAX_STRIP: usize = 10_000;

const D: usize = 512;
const CANVAS: usize = 512;

/// Which numbers to run with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Precision {
    /// The released model's arithmetic: 2-bit CQ for the attention projections and the reader's pointwise layers.
    Deploy2Bit,
    /// The f32 source checkpoint as published.
    Float,
}

/// One detected object region (unnamed: names come from the language decoder, which only the official engine runs).
#[derive(Debug, Clone, serde::Serialize)]
pub struct MirageObject {
    /// `[x0, y0, x1, y1]` on a 0..1000 scale of the original image axes.
    pub bbox: [i32; 4],
    pub score: f32,
    /// Instance mask in the requested format (see `vision_mirage_mask`), when masks were asked for.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mask: Option<serde_json::Value>,
}

/// One read text region.
#[derive(Debug, Clone, serde::Serialize)]
pub struct MirageText {
    pub string: String,
    pub bbox: [i32; 4],
    pub score: f32,
}

/// Result of one image.
#[derive(Debug, Clone, serde::Serialize)]
pub struct MirageResult {
    pub engine: &'static str,
    pub objects: Vec<MirageObject>,
    pub text: Vec<MirageText>,
    /// Milliseconds spent in the encoder + heads, and in the text reader.
    pub encode_ms: u64,
    pub read_ms: u64,
}

/// Request options.
#[derive(Debug, Clone)]
pub struct MirageOptions {
    /// Minimum object detection score (default 0.3).
    pub conf: f32,
    /// Minimum text detection score (default 0.3).
    pub text_conf: f32,
    /// Read text strings (false = boxes only).
    pub read_text: bool,
    /// Compute instance masks in this format (None = no masks, the cheaper default).
    pub masks: Option<crate::vision_mirage_mask::MaskFormat>,
}

impl Default for MirageOptions {
    fn default() -> Self {
        Self {
            conf: 0.3,
            text_conf: 0.3,
            read_text: true,
            masks: None,
        }
    }
}

struct T {
    shape: Vec<usize>,
    v: Vec<f32>,
}

/// A loaded Mirage model (encoder, detector and reader weights).
pub struct MirageModel {
    w: HashMap<String, T>,
    /// The OCR alphabet: index 0 is the CTC blank, 1.. are these characters.
    charset: Vec<char>,
    pub precision: Precision,
    /// SHA-256 of the weight file (provenance).
    pub weights_sha256: String,
}

fn bad(code: &str) -> String {
    code.to_string()
}

/// The reader alphabet in the order stored in the released `mirage.cact` (record of 306 code points): Python's
/// `string.printable[:95]` (digits, a-z, A-Z, punctuation, space), Latin-1 letters U+00C0..U+00FF without x/÷,
/// Latin Extended-A U+0100..U+017F, then 21 symbols.
pub fn mirage_charset() -> Vec<char> {
    let mut cs: Vec<char> = Vec::with_capacity(306);
    cs.extend('0'..='9');
    cs.extend('a'..='z');
    cs.extend('A'..='Z');
    cs.extend("!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~ ".chars());
    cs.extend(
        (0xC0u32..0x100)
            .filter(|c| *c != 0xD7 && *c != 0xF7)
            .filter_map(char::from_u32),
    );
    cs.extend((0x100u32..0x180).filter_map(char::from_u32));
    cs.extend("€£¥°©®§¶·«»¿¡–—‘’“”…•".chars());
    cs
}

// ------------------------------------------------------------------------------------------------ small ops

#[inline]
fn silu(x: f32) -> f32 {
    x / (1.0 + (-x).exp())
}
#[inline]
fn sigm(x: f32) -> f32 {
    1.0 / (1.0 + (-x).exp())
}
#[inline]
fn gelu(x: f32) -> f32 {
    0.5 * x * (1.0 + ((2.0f32 / std::f32::consts::PI).sqrt() * (x + 0.044715 * x * x * x)).tanh())
}

/// Zero-centred-scale RMSNorm over the last axis (width `c`) of every row: (1+s) * x / sqrt(mean(x^2) + 1e-6).
fn rms_rows(x: &[f32], c: usize, s: &[f32]) -> Vec<f32> {
    let mut o = vec![0f32; x.len()];
    o.par_chunks_mut(c).zip(x.par_chunks(c)).for_each(|(o, x)| {
        let r = 1.0 / (x.iter().map(|v| v * v).sum::<f32>() / c as f32 + 1e-6).sqrt();
        for i in 0..c {
            o[i] = (1.0 + s[i]) * x[i] * r;
        }
    });
    o
}

/// `x[n, k] @ w[k, m]` (row-major), parallel over rows.
fn matmul(x: &[f32], k: usize, w: &[f32], m: usize) -> Vec<f32> {
    let n = x.len() / k;
    let mut o = vec![0f32; n * m];
    o.par_chunks_mut(m).enumerate().for_each(|(r, orow)| {
        let xr = &x[r * k..(r + 1) * k];
        for (i, &a) in xr.iter().enumerate() {
            if a == 0.0 {
                continue;
            }
            let wr = &w[i * m..(i + 1) * m];
            for j in 0..m {
                orow[j] += a * wr[j];
            }
        }
    });
    o
}

/// 2-D convolution on an HWC map with a flax HWIO kernel and symmetric padding of kh/2, kw/2.
/// `depthwise` = one input channel per output channel (kernel `[kh, kw, 1, C]`).
#[allow(clippy::too_many_arguments)]
fn conv2d(
    x: &[f32],
    h: usize,
    w: usize,
    c: usize,
    k: &[f32],
    kh: usize,
    kw: usize,
    co: usize,
    sh: usize,
    sw: usize,
    depthwise: bool,
) -> (Vec<f32>, usize, usize) {
    let (ph, pw) = (kh / 2, kw / 2);
    let oh = (h + 2 * ph - kh) / sh + 1;
    let ow = (w + 2 * pw - kw) / sw + 1;
    let mut o = vec![0f32; oh * ow * co];
    o.par_chunks_mut(ow * co)
        .enumerate()
        .for_each(|(oy, orow)| {
            for ox in 0..ow {
                let out = &mut orow[ox * co..(ox + 1) * co];
                for i in 0..kh {
                    let iy = (oy * sh + i) as isize - ph as isize;
                    if iy < 0 || iy >= h as isize {
                        continue;
                    }
                    for j in 0..kw {
                        let ix = (ox * sw + j) as isize - pw as isize;
                        if ix < 0 || ix >= w as isize {
                            continue;
                        }
                        let px = &x[(iy as usize * w + ix as usize) * c..][..c];
                        if depthwise {
                            let kk = &k[(i * kw + j) * co..][..co];
                            for ch in 0..co {
                                out[ch] += px[ch] * kk[ch];
                            }
                        } else {
                            for (ci, &a) in px.iter().enumerate() {
                                let kk = &k[((i * kw + j) * c + ci) * co..][..co];
                                for ch in 0..co {
                                    out[ch] += a * kk[ch];
                                }
                            }
                        }
                    }
                }
            }
        });
    (o, oh, ow)
}

/// Sequency-ordered, normalised Walsh-Hadamard transform of one vector (the HConvGLU basis; self-inverse).
fn walsh_sequency(x: &mut [f32], tmp: &mut [f32]) {
    let n = x.len();
    let mut width = 1;
    while width < n {
        // blocks of 2*width: left = first half, right = second half with alternating signs; outputs interleave
        let blocks = n / (2 * width);
        for b in 0..blocks {
            let base = b * 2 * width;
            for t in 0..width {
                let l = x[base + t];
                let r = if t % 2 == 0 {
                    x[base + width + t]
                } else {
                    -x[base + width + t]
                };
                tmp[base + 2 * t] = l + r;
                tmp[base + 2 * t + 1] = l - r;
            }
        }
        x.copy_from_slice(tmp);
        width *= 2;
    }
    let s = 1.0 / (n as f32).sqrt();
    x.iter_mut().for_each(|v| *v *= s);
}

/// Banded mixing in Walsh coordinates: out_j = sum_{t=-r..r} w[j, t+r] * u[j+t], zero outside the vector.
fn band(u: &[f32], w: &[f32], k: usize, out: &mut [f32]) {
    let n = u.len();
    let r = k / 2;
    for j in 0..n {
        let lo = j.saturating_sub(r);
        let hi = (j + r).min(n - 1);
        let wr = &w[j * k..(j + 1) * k];
        let mut acc = 0f32;
        for (src, &uv) in u.iter().enumerate().take(hi + 1).skip(lo) {
            acc += wr[src + r - j] * uv;
        }
        out[j] = acc;
    }
}

// ------------------------------------------------------------------------------------------------ model

impl MirageModel {
    fn t(&self, name: &str) -> &[f32] {
        // Shapes were validated at load; a missing name is a programming error caught by `validate`.
        &self.w[name].v
    }

    /// Loads `mirage.safetensors` (+ `config.json`) from `dir`.
    pub fn load(dir: &Path, precision: Precision) -> Result<Self, String> {
        let cfg_path = dir.join("config.json");
        let cfg: serde_json::Value = serde_json::from_slice(&read_regular(&cfg_path, 1 << 20)?)
            .map_err(|_| bad("mirage-config-invalid"))?;
        // SECURITY (CWE-20): accept only the geometry this implementation computes.
        let a = &cfg["architecture"];
        let want = [
            ("dim", 512),
            ("body_layers", 16),
            ("attn_layers", 12),
            ("attn_heads", 4),
            ("attn_kv_heads", 1),
            ("attn_qk_dim", 32),
            ("attn_v_dim", 64),
            ("hconv_kernel", 65),
            ("registers", 4),
            ("canvas", 512),
            ("dense_dim", 128),
            ("reader_dim", 384),
            ("reader_blocks", 4),
            ("read_width", 320),
        ];
        if cfg["model_type"].as_str() != Some("mirage")
            || want.iter().any(|(k, v)| a[*k].as_u64() != Some(*v))
        {
            return Err(bad("mirage-config-unsupported"));
        }
        let bytes = read_regular(&dir.join("mirage.safetensors"), MAX_MIRAGE_BYTES)?;
        let weights_sha256 = {
            use sha2::Digest;
            hex::encode(sha2::Sha256::digest(&bytes))
        };
        let mut w = parse_safetensors_f32(&bytes)?;
        drop(bytes);
        validate(&w)?;
        if precision == Precision::Deploy2Bit {
            // The released model computes these matrices with 2-bit CQ weights (all other tensors are FP16/FP32).
            let mut names: Vec<String> = Vec::new();
            for l in 0..12 {
                for p in ["q_proj", "k_proj", "v_proj", "gate_proj", "out_proj"] {
                    names.push(format!("top_{l}/self_attn/{p}/kernel"));
                }
            }
            for p in [
                "pw_0", "pw_1", "pw_2", "up_0", "up_1", "up_2", "up_3", "down_0", "down_1",
                "down_2", "down_3", "out",
            ] {
                names.push(format!("reader/{p}/kernel"));
            }
            names
                .par_iter()
                .map(|n| {
                    let t = &w[n];
                    (n.clone(), cq2_kernel_in_out(&t.v, t.shape[0], t.shape[1]))
                })
                .collect::<Vec<_>>()
                .into_iter()
                .for_each(|(n, v)| {
                    if let Some(t) = w.get_mut(&n) {
                        t.v = v;
                    }
                });
        }
        // MRG-6 (measured 2026-12-12): the released .cact stores every other tensor as FP16 (only the detector's
        // output kernel and bias stay FP32). Rounding them the same way makes the deploy numbers match the official
        // engine more closely (flat grey picture: 3/3 low-score text boxes found, none before).
        if precision == Precision::Deploy2Bit {
            for (n, t) in w.iter_mut() {
                let cq2 = (n.contains("self_attn/") && n.ends_with("_proj/kernel"))
                    || (n.starts_with("reader/") && n.ends_with("/kernel"));
                if cq2 || n == "dense/out/kernel" || n == "dense/bias" {
                    continue;
                }
                t.v.iter_mut()
                    .for_each(|x| *x = half::f16::from_f32(*x).to_f32());
            }
        }
        Ok(Self {
            w,
            charset: mirage_charset(),
            precision,
            weights_sha256,
        })
    }

    /// Runs detection (+ OCR when asked) on one RGB image.
    pub fn describe(&self, img: &Rgb, opt: &MirageOptions) -> Result<MirageResult, String> {
        let (iw, ih) = (img.width as usize, img.height as usize);
        if iw == 0 || ih == 0 {
            return Err(bad("mirage-image-empty"));
        }
        let t0 = std::time::Instant::now();
        // ---- 1 letterbox: scale the long side to 512, image top-left, padding masked
        let r = CANVAS as f64 / iw.max(ih) as f64;
        let w = ((iw as f64 * r).round_ties_even() as usize).clamp(1, CANVAS);
        let h = ((ih as f64 * r).round_ties_even() as usize).clamp(1, CANVAS);
        let small = crate::ocr::resize_bilinear_u8(&img.pixels, iw, ih, w, h);
        let mut canvas = vec![0f32; CANVAS * CANVAS * 3];
        for y in 0..h {
            for x in 0..w {
                for c in 0..3 {
                    canvas[(y * CANVAS + x) * 3 + c] =
                        small[(y * w + x) * 3 + c] as f32 / 127.5 - 1.0;
                }
            }
        }
        let mask = |s: usize| -> Vec<f32> {
            let g = CANVAS / s;
            let (mh, mw) = (h.div_ceil(s), w.div_ceil(s));
            (0..g * g)
                .map(|i| if i / g < mh && i % g < mw { 1.0 } else { 0.0 })
                .collect()
        };
        let apply_mask = |x: &mut [f32], m: &[f32], c: usize| {
            x.chunks_mut(c).zip(m).for_each(|(row, &mv)| {
                if mv == 0.0 {
                    row.iter_mut().for_each(|v| *v = 0.0);
                }
            })
        };
        // ---- stem: 5 stride-2 stages
        let (mut f, mut fh, mut fw) = conv2d(
            &canvas,
            CANVAS,
            CANVAS,
            3,
            self.t("stem/w0"),
            3,
            3,
            32,
            2,
            2,
            false,
        );
        f = rms_rows(&f, 32, self.t("stem/norm_0/scale"));
        apply_mask(&mut f, &mask(2), 32);
        let chans = [32usize, 64, 128, 256, 512];
        let mut s_maps: HashMap<usize, Vec<f32>> = HashMap::new();
        for j in 1..5 {
            let ci = chans[j - 1];
            let a: Vec<f32> = f.iter().map(|&v| silu(v)).collect();
            let (dw, oh, ow) = conv2d(
                &a,
                fh,
                fw,
                ci,
                self.t(&format!("stem/dw_{j}")),
                3,
                3,
                ci,
                2,
                2,
                true,
            );
            let pw = matmul(&dw, ci, self.t(&format!("stem/pw_{j}/kernel")), chans[j]);
            f = rms_rows(&pw, chans[j], self.t(&format!("stem/norm_{j}/scale")));
            apply_mask(&mut f, &mask(1 << (j + 1)), chans[j]);
            fh = oh;
            fw = ow;
            s_maps.insert(1 << (j + 1), f.iter().map(|&v| silu(v)).collect());
        }
        let m32 = mask(32);
        let mut x = s_maps[&32].clone(); // 16x16x512
                                         // ---- body: 16 blocks
        for b in 0..16 {
            let p = format!("body_{b}/");
            let z = rms_rows(&x, D, self.t(&format!("{p}mix_norm/scale")));
            let (mut v, _, _) = conv2d(
                &z,
                16,
                16,
                D,
                self.t(&format!("{p}mix/dw_value")),
                3,
                3,
                D,
                1,
                1,
                true,
            );
            let (mut g, _, _) = conv2d(
                &z,
                16,
                16,
                D,
                self.t(&format!("{p}mix/dw_gate")),
                3,
                3,
                D,
                1,
                1,
                true,
            );
            let (bv, bg) = (
                self.t(&format!("{p}mix/b_value")),
                self.t(&format!("{p}mix/b_gate")),
            );
            for i in 0..256 {
                for c in 0..D {
                    v[i * D + c] = (v[i * D + c] + bv[c]) * silu(g[i * D + c] + bg[c]);
                }
            }
            g.clear();
            let (mut d, _, _) = conv2d(
                &v,
                16,
                16,
                D,
                self.t(&format!("{p}mix/dw_down")),
                3,
                3,
                D,
                1,
                1,
                true,
            );
            apply_mask(&mut d, &m32, D);
            x.iter_mut().zip(&d).for_each(|(a, b)| *a += b);
            let hn = rms_rows(&x, D, self.t(&format!("{p}hconv_norm/scale")));
            let hh = self.hconv(&format!("{p}hconv/"), &hn);
            // GRN over valid cells
            let (gm, bt) = (
                self.t(&format!("{p}grn/gamma")),
                self.t(&format!("{p}grn/beta")),
            );
            let mut rc = vec![0f32; D];
            for i in 0..256 {
                if m32[i] > 0.0 {
                    for c in 0..D {
                        rc[c] += hh[i * D + c] * hh[i * D + c];
                    }
                }
            }
            rc.iter_mut().for_each(|v| *v = (*v + 1e-6).sqrt());
            let rb = rc.iter().sum::<f32>() / D as f32;
            for i in 0..256 {
                if m32[i] > 0.0 {
                    for c in 0..D {
                        let hv = hh[i * D + c];
                        x[i * D + c] += hv + gm[c] * hv * rc[c] / (rb + 1e-6) + bt[c];
                    }
                }
            }
        }
        // ---- attention: 12 blocks over 256 cells + 4 registers
        let nt = 260;
        let mut zt = x.clone();
        zt.extend_from_slice(self.t("registers"));
        let mz: Vec<f32> = (0..nt)
            .map(|i| if i < 256 { m32[i] } else { 1.0 })
            .collect();
        let mut levels: Vec<Vec<f32>> = vec![zt.clone()];
        let rope = rope_tables();
        for l in 0..12 {
            let p = format!("top_{l}/");
            let zn = rms_rows(&zt, D, self.t(&format!("{p}attn_norm/scale")));
            let a = self.attention(&p, &zn, &mz, &rope);
            let an = rms_rows(&a, D, self.t(&format!("{p}post_attn_norm/scale")));
            let gate = sigm(self.t(&format!("{p}attn_gate"))[0]);
            for i in 0..nt {
                if mz[i] > 0.0 {
                    for c in 0..D {
                        zt[i * D + c] += gate * an[i * D + c];
                    }
                }
            }
            let hn = rms_rows(&zt, D, self.t(&format!("{p}hconv_norm/scale")));
            let hc = self.hconv(&format!("{p}hconv/"), &hn);
            for i in 0..nt {
                if mz[i] > 0.0 {
                    for c in 0..D {
                        zt[i * D + c] += hc[i * D + c];
                    }
                }
            }
            levels.push(zt.clone());
        }
        // ---- gated level memory (registers dropped)
        let mut e = rms_rows(&zt[..256 * D], D, self.t("enc_norm/scale"));
        let gates = self.t("level_gates");
        for (l, lv) in levels.iter().take(12).enumerate() {
            let n = rms_rows(&lv[..256 * D], D, self.t(&format!("level_norm_{l}/scale")));
            for i in 0..256 {
                for c in 0..D {
                    e[i * D + c] += gates[l * D + c] * n[i * D + c];
                }
            }
        }
        apply_mask(&mut e, &m32, D);
        // ---- neck -> D (64x64x128)
        let dd = 128;
        let coarse = matmul(&e, D, self.t("dense/coarse/kernel"), dd);
        let mid = matmul(&s_maps[&16], 256, self.t("dense/mid/kernel"), dd);
        let mut tmap = up2(&coarse, 16, 16, dd);
        tmap.iter_mut().zip(&mid).for_each(|(a, b)| *a += b);
        self.resblock(
            &mut tmap,
            32,
            32,
            "dense/neck_dw",
            "dense/neck_norm/scale",
            "dense/neck_pw/kernel",
        );
        let fine = matmul(&s_maps[&8], 128, self.t("dense/fine/kernel"), dd);
        let mut fmap = up2(&tmap, 32, 32, dd);
        fmap.iter_mut().zip(&fine).for_each(|(a, b)| *a += b);
        for i in 0..3 {
            self.resblock(
                &mut fmap,
                64,
                64,
                &format!("dense/dw_{i}"),
                &format!("dense/block_norm_{i}/scale"),
                &format!("dense/pw_{i}/kernel"),
            );
        }
        let dmap: Vec<f32> = rms_rows(&fmap, dd, self.t("dense/final_norm/scale"))
            .into_iter()
            .map(silu)
            .collect();
        // ---- detector: 10 outputs per cell (2 heat logits, obj w/h, text w/h, obj dx/dy, text dx/dy)
        let mut out = matmul(&dmap, dd, self.t("dense/out/kernel"), 10);
        let bias = self.t("dense/bias");
        out.chunks_mut(10)
            .for_each(|row| row.iter_mut().zip(bias).for_each(|(a, b)| *a += b));
        let m8 = mask(8);
        let enc_ms = t0.elapsed().as_millis() as u64;
        let mut objects = Vec::new();
        let mut obj_px: Vec<[f32; 4]> = Vec::new();
        let mut texts = Vec::new();
        for kind in 0..2 {
            let thr = if kind == 0 { opt.conf } else { opt.text_conf };
            let mut found: Vec<([f32; 4], f32)> = Vec::new();
            for i in 0..64 {
                for j in 0..64 {
                    if m8[i * 64 + j] == 0.0 {
                        continue;
                    }
                    let hv = out[(i * 64 + j) * 10 + kind];
                    // 3x3 local maximum among valid cells
                    let mut peak = true;
                    'nb: for di in -1i32..=1 {
                        for dj in -1i32..=1 {
                            let (y, xx) = (i as i32 + di, j as i32 + dj);
                            if (di, dj) == (0, 0) || !(0..64).contains(&y) || !(0..64).contains(&xx)
                            {
                                continue;
                            }
                            let q = y as usize * 64 + xx as usize;
                            if m8[q] > 0.0 && out[q * 10 + kind] > hv {
                                peak = false;
                                break 'nb;
                            }
                        }
                    }
                    let s = sigm(hv);
                    if !peak || s < thr {
                        continue;
                    }
                    let v = &out[(i * 64 + j) * 10..][..10];
                    let (bw, bh, dx, dy) = (
                        v[2 + 2 * kind].abs(),
                        v[3 + 2 * kind].abs(),
                        v[6 + 2 * kind],
                        v[7 + 2 * kind],
                    );
                    let (cx, cy) = (j as f32 + dx, i as f32 + dy);
                    // grid units -> original-image pixels, clipped to the image
                    let sc = (CANVAS as f64 / 64.0 / r) as f32;
                    let bx = [
                        ((cx - bw / 2.0) * sc).clamp(0.0, iw as f32),
                        ((cy - bh / 2.0) * sc).clamp(0.0, ih as f32),
                        ((cx + bw / 2.0) * sc).clamp(0.0, iw as f32),
                        ((cy + bh / 2.0) * sc).clamp(0.0, ih as f32),
                    ];
                    found.push((bx, s));
                }
            }
            found.sort_by(|a, b| b.1.total_cmp(&a.1));
            found.truncate(if kind == 0 { MAX_OBJECTS } else { MAX_TEXT });
            for (bx, s) in found {
                let b1000 = [
                    (bx[0] / iw as f32 * 1000.0).round() as i32,
                    (bx[1] / ih as f32 * 1000.0).round() as i32,
                    (bx[2] / iw as f32 * 1000.0).round() as i32,
                    (bx[3] / ih as f32 * 1000.0).round() as i32,
                ];
                let score = (s * 1000.0).round() / 1000.0;
                if kind == 0 {
                    objects.push(MirageObject {
                        bbox: b1000,
                        score,
                        mask: None,
                    });
                    obj_px.push(bx);
                } else {
                    texts.push((bx, b1000, score));
                }
            }
        }
        // ---- instance masks (published "Instance masks" maths): shared 32 prototypes on a 128 grid, 32 coefficients
        // per object taken at its box-centre cell of the 64 grid, sigmoid inside the box support only.
        if let (Some(fmt), false) = (opt.masks, objects.is_empty()) {
            let m4 = mask(4);
            let mut u = up2(&dmap, 64, 64, dd);
            let edge = matmul(&s_maps[&4], 64, self.t("dense/edge/kernel"), dd);
            u.iter_mut().zip(&edge).for_each(|(a, b)| *a += b);
            apply_mask(&mut u, &m4, dd);
            let protos = self.mask_branch(u, 128, "proto", &m4, "protos");
            let coefs = self.mask_branch(dmap.clone(), 64, "coef", &m8, "coef");
            let at = crate::vision_mirage_mask::Placement { r, iw, ih };
            let g = crate::vision_mirage_mask::GRID;
            for (obj, bx) in objects.iter_mut().zip(&obj_px) {
                let cb: Vec<f64> = bx.iter().map(|&v| v as f64 * r).collect(); // canvas px
                let (cx, cy) = ((cb[0] + cb[2]) / 2.0, (cb[1] + cb[3]) / 2.0);
                let ci = ((cy / 8.0).floor() as usize).min(63);
                let cj = ((cx / 8.0).floor() as usize).min(63);
                let a = &coefs[(ci * 64 + cj) * 32..][..32];
                let (ki, kj) = (
                    ((cy / 4.0) as usize).min(g - 1),
                    ((cx / 4.0) as usize).min(g - 1),
                );
                let mut prob = vec![0f32; g * g];
                for y in 0..g {
                    let py = (y as f64 + 0.5) * 4.0;
                    for x in 0..g {
                        let px = (x as f64 + 0.5) * 4.0;
                        let in_box = px >= cb[0] && px <= cb[2] && py >= cb[1] && py <= cb[3];
                        if in_box || (y, x) == (ki, kj) {
                            let l: f32 = protos[(y * g + x) * 32..][..32]
                                .iter()
                                .zip(a)
                                .map(|(p, c)| p * c)
                                .sum();
                            prob[y * g + x] = sigm(l);
                        }
                    }
                }
                obj.mask = Some(crate::vision_mirage_mask::render(&prob, fmt, at, *bx));
            }
        }
        let t1 = std::time::Instant::now();
        let mut text = Vec::new();
        for (bx, b1000, score) in texts {
            let string = if opt.read_text {
                self.read_box(img, bx)?
            } else {
                String::new()
            };
            text.push(MirageText {
                string,
                bbox: b1000,
                score,
            });
        }
        Ok(MirageResult {
            engine: "nexus-native",
            objects,
            text,
            encode_ms: enc_ms,
            read_ms: t1.elapsed().as_millis() as u64,
        })
    }

    /// One mask-head branch: two masked residual blocks, then RMS norm, SiLU and a 128 -> 32 projection.
    fn mask_branch(
        &self,
        mut y: Vec<f32>,
        side: usize,
        pre: &str,
        valid: &[f32],
        out: &str,
    ) -> Vec<f32> {
        for i in 0..2 {
            self.resblock(
                &mut y,
                side,
                side,
                &format!("dense/{pre}_dw_{i}"),
                &format!("dense/{pre}_norm_{i}/scale"),
                &format!("dense/{pre}_pw_{i}/kernel"),
            );
            y.chunks_mut(128).zip(valid).for_each(|(row, &v)| {
                if v == 0.0 {
                    row.iter_mut().for_each(|x| *x = 0.0);
                }
            });
        }
        let n: Vec<f32> = rms_rows(&y, 128, self.t(&format!("dense/{pre}_final_norm/scale")))
            .into_iter()
            .map(silu)
            .collect();
        matmul(&n, 128, self.t(&format!("dense/{out}/kernel")), 32)
    }

    fn resblock(&self, f: &mut [f32], h: usize, w: usize, dw: &str, norm: &str, pw: &str) {
        let c = 128;
        let n: Vec<f32> = rms_rows(f, c, self.t(norm)).into_iter().map(silu).collect();
        let (d, _, _) = conv2d(&n, h, w, c, self.t(dw), 3, 3, c, 1, 1, true);
        let p = matmul(&d, c, self.t(pw), c);
        f.iter_mut().zip(&p).for_each(|(a, b)| *a += b);
    }

    /// HConvGLU on every row of `x` (width 512): y = W Bo[GELU(Bg W x + b) * Bv W x], W = sequency Walsh.
    fn hconv(&self, p: &str, x: &[f32]) -> Vec<f32> {
        let (bg, bv, bo, gb) = (
            self.t(&format!("{p}gate_conv")),
            self.t(&format!("{p}value_conv")),
            self.t(&format!("{p}out_conv")),
            self.t(&format!("{p}gate_bias")),
        );
        let mut o = vec![0f32; x.len()];
        o.par_chunks_mut(D).zip(x.par_chunks(D)).for_each(|(o, x)| {
            let mut u = x.to_vec();
            let mut tmp = vec![0f32; D];
            walsh_sequency(&mut u, &mut tmp);
            let mut g = vec![0f32; D];
            let mut v = vec![0f32; D];
            band(&u, bg, 65, &mut g);
            band(&u, bv, 65, &mut v);
            for c in 0..D {
                g[c] = gelu(g[c] + gb[c]) * v[c];
            }
            band(&g, bo, 65, o);
            walsh_sequency(o, &mut tmp);
        });
        o
    }

    /// Bidirectional GQA (4 query heads, 1 kv head, qk 32, v 64) with 2-D RoPE on the 256 cells, registers unrotated.
    fn attention(&self, p: &str, z: &[f32], mz: &[f32], rope: &(Vec<f32>, Vec<f32>)) -> Vec<f32> {
        let nt = mz.len();
        let mut q = matmul(z, D, self.t(&format!("{p}self_attn/q_proj/kernel")), 128);
        let mut k = matmul(z, D, self.t(&format!("{p}self_attn/k_proj/kernel")), 32);
        let v = matmul(z, D, self.t(&format!("{p}self_attn/v_proj/kernel")), 64);
        q = rms_rows(&q, 32, self.t(&format!("{p}self_attn/q_norm/scale")));
        k = rms_rows(&k, 32, self.t(&format!("{p}self_attn/k_norm/scale")));
        let (cos, sin) = rope;
        let rot = |x: &mut [f32], tok: usize| {
            // pairs (r, r+16): r < 8 rotate by the row position, r >= 8 by the column position
            for r in 0..16 {
                let (c, s) = (cos[tok * 16 + r], sin[tok * 16 + r]);
                let (a, b) = (x[r], x[r + 16]);
                x[r] = a * c - b * s;
                x[r + 16] = b * c + a * s;
            }
        };
        for tok in 0..256 {
            for hd in 0..4 {
                rot(&mut q[tok * 128 + hd * 32..][..32], tok);
            }
            rot(&mut k[tok * 32..][..32], tok);
        }
        let scale = 1.0 / (32f32).sqrt();
        let mut a = vec![0f32; nt * 256];
        a.par_chunks_mut(256).enumerate().for_each(|(pq, arow)| {
            let mut sc = vec![0f32; nt];
            for hd in 0..4 {
                let qv = &q[pq * 128 + hd * 32..][..32];
                let mut mx = f32::NEG_INFINITY;
                for j in 0..nt {
                    sc[j] = if mz[j] > 0.0 {
                        let kv = &k[j * 32..][..32];
                        qv.iter().zip(kv).map(|(x, y)| x * y).sum::<f32>() * scale
                    } else {
                        f32::NEG_INFINITY
                    };
                    mx = mx.max(sc[j]);
                }
                let mut sum = 0f32;
                sc.iter_mut().for_each(|s| {
                    *s = (*s - mx).exp();
                    sum += *s;
                });
                let out = &mut arow[hd * 64..][..64];
                for j in 0..nt {
                    let wgt = sc[j] / sum;
                    if wgt == 0.0 {
                        continue;
                    }
                    let vv = &v[j * 64..][..64];
                    for d in 0..64 {
                        out[d] += wgt * vv[d];
                    }
                }
            }
        });
        let g = matmul(z, D, self.t(&format!("{p}self_attn/gate_proj/kernel")), 256);
        a.iter_mut().zip(&g).for_each(|(x, gv)| *x *= sigm(*gv));
        matmul(&a, 256, self.t(&format!("{p}self_attn/out_proj/kernel")), D)
    }

    /// Crops a text box from the original image, resizes it to 48 px high (aspect kept) and reads it.
    fn read_box(&self, img: &Rgb, bx: [f32; 4]) -> Result<String, String> {
        let (iw, ih) = (img.width as usize, img.height as usize);
        let x0 = (bx[0].floor() as usize).min(iw.saturating_sub(1));
        let y0 = (bx[1].floor() as usize).min(ih.saturating_sub(1));
        let x1 = (bx[2].ceil() as usize).clamp(x0 + 1, iw);
        let y1 = (bx[3].ceil() as usize).clamp(y0 + 1, ih);
        let (cw, ch) = (x1 - x0, y1 - y0);
        let mut crop = vec![0u8; cw * ch * 3];
        for y in 0..ch {
            let s = ((y0 + y) * iw + x0) * 3;
            crop[y * cw * 3..(y + 1) * cw * 3].copy_from_slice(&img.pixels[s..s + cw * 3]);
        }
        let u = ((48.0 * cw as f64 / ch as f64).round_ties_even() as usize).clamp(1, MAX_STRIP);
        let strip = crate::ocr::resize_bilinear_u8(&crop, cw, ch, u, 48);
        Ok(self.read_strip(&strip, u))
    }

    /// Reads one 48 x `u` RGB strip: overlapping 320 px windows every 224 px, central frames joined, one greedy CTC
    /// collapse across the seams (blank = 0; `previous` also updates on blanks).
    pub fn read_strip(&self, strip: &[u8], u: usize) -> String {
        let nwin = 1 + u.saturating_sub(320).div_ceil(224);
        let mut ids: Vec<usize> = Vec::new();
        for jw in 0..nwin {
            let x = 224 * jw;
            let mut win = vec![127.0f32 / 127.5 - 1.0; 48 * 320 * 3];
            for y in 0..48 {
                for xx in 0..320.min(u.saturating_sub(x)) {
                    for c in 0..3 {
                        win[(y * 320 + xx) * 3 + c] =
                            strip[(y * u + x + xx) * 3 + c] as f32 / 127.5 - 1.0;
                    }
                }
            }
            let logits = self.reader_window(&win);
            let lo = if x == 0 { 0 } else { 12 };
            let hi = if x + 320 >= u {
                (u - x).div_ceil(4)
            } else {
                68
            };
            for t in lo..hi.min(80) {
                let row = &logits[t * 307..(t + 1) * 307];
                let mut best = 0;
                for (i, &vv) in row.iter().enumerate() {
                    if vv > row[best] {
                        best = i;
                    }
                }
                ids.push(best);
            }
        }
        let mut s = String::new();
        let mut prev = 0;
        for l in ids {
            if l != 0 && l != prev {
                if let Some(c) = self.charset.get(l - 1) {
                    s.push(*c);
                }
            }
            prev = l;
        }
        s
    }

    /// Reader forward pass on one 48x320 window -> 80 x 307 logits.
    fn reader_window(&self, j: &[f32]) -> Vec<f32> {
        let p = "reader/";
        let (g, mut gh, mut gw) = conv2d(j, 48, 320, 3, self.t("reader/w0"), 3, 3, 32, 2, 2, false);
        let mut g = rms_rows(&g, 32, self.t("reader/stage_norm_0/scale"));
        let chans = [32usize, 64, 128, 384];
        let strides = [(2, 2), (2, 1), (2, 1)];
        for s in 0..3 {
            let a: Vec<f32> = g.iter().map(|&v| silu(v)).collect();
            let (d, oh, ow) = conv2d(
                &a,
                gh,
                gw,
                chans[s],
                self.t(&format!("{p}dw_{s}")),
                3,
                3,
                chans[s],
                strides[s].0,
                strides[s].1,
                true,
            );
            g = rms_rows(
                &matmul(
                    &d,
                    chans[s],
                    self.t(&format!("{p}pw_{s}/kernel")),
                    chans[s + 1],
                ),
                chans[s + 1],
                self.t(&format!("{p}stage_norm_{}/scale", s + 1)),
            );
            gh = oh;
            gw = ow;
        }
        // mean over height of SiLU -> gw x 384
        let c = 384;
        let mut z = vec![0f32; gw * c];
        for y in 0..gh {
            for x in 0..gw {
                for ch in 0..c {
                    z[x * c + ch] += silu(g[(y * gw + x) * c + ch]) / gh as f32;
                }
            }
        }
        for b in 0..4 {
            let n = rms_rows(&z, c, self.t(&format!("{p}norm_{b}/scale")));
            let (h, _, _) = conv2d(
                &n,
                1,
                gw,
                c,
                self.t(&format!("{p}mix_{b}")),
                1,
                5,
                c,
                1,
                1,
                true,
            );
            let up = matmul(&h, c, self.t(&format!("{p}up_{b}/kernel")), 2 * c);
            let mut gv = vec![0f32; gw * c];
            for t in 0..gw {
                for ch in 0..c {
                    gv[t * c + ch] = up[t * 2 * c + ch] * silu(up[t * 2 * c + c + ch]);
                }
            }
            let dn = matmul(&gv, c, self.t(&format!("{p}down_{b}/kernel")), c);
            z.iter_mut().zip(&dn).for_each(|(a, b)| *a += b);
        }
        let n = rms_rows(&z, c, self.t("reader/final_norm/scale"));
        let mut lg = matmul(&n, c, self.t("reader/out/kernel"), 307);
        let bias = self.t("reader/out/bias");
        lg.chunks_mut(307)
            .for_each(|r| r.iter_mut().zip(bias).for_each(|(a, b)| *a += b));
        lg
    }
}

/// cos/sin tables (256 tokens x 16 pairs) for the encoder's 2-D RoPE: pair r<8 uses the row, r>=8 the column,
/// frequency theta^(-2(r mod 8)/16), theta = 10,000.
fn rope_tables() -> (Vec<f32>, Vec<f32>) {
    let mut cos = vec![0f32; 256 * 16];
    let mut sin = vec![0f32; 256 * 16];
    for tok in 0..256 {
        let (row, col) = ((tok / 16) as f64, (tok % 16) as f64);
        for r in 0..16 {
            let fr = 10000f64.powf(-2.0 * (r % 8) as f64 / 16.0);
            let ang = if r < 8 { row * fr } else { col * fr };
            cos[tok * 16 + r] = ang.cos() as f32;
            sin[tok * 16 + r] = ang.sin() as f32;
        }
    }
    (cos, sin)
}

/// Nearest-neighbour 2x upsampling of an HWC map.
fn up2(x: &[f32], h: usize, w: usize, c: usize) -> Vec<f32> {
    let mut o = vec![0f32; 4 * h * w * c];
    for y in 0..2 * h {
        for xx in 0..2 * w {
            o[(y * 2 * w + xx) * c..][..c].copy_from_slice(&x[((y / 2) * w + xx / 2) * c..][..c]);
        }
    }
    o
}

/// Reads a regular file (no symlink) of at most `cap` bytes. SECURITY: CWE-59, CWE-400.
fn read_regular(p: &Path, cap: u64) -> Result<Vec<u8>, String> {
    let m = std::fs::symlink_metadata(p).map_err(|_| bad("mirage-file-missing"))?;
    if !m.is_file() || m.len() > cap {
        return Err(bad("mirage-file-refused"));
    }
    std::fs::read(p).map_err(|_| bad("mirage-file-unreadable"))
}

/// Parses a safetensors buffer into f32 tensors (F32/F16/BF16). SECURITY: offsets must match shapes exactly.
fn parse_safetensors_f32(bytes: &[u8]) -> Result<HashMap<String, T>, String> {
    let e = || bad("mirage-safetensors-invalid");
    if bytes.len() < 8 {
        return Err(e());
    }
    let n = u64::from_le_bytes(bytes[..8].try_into().map_err(|_| e())?) as usize;
    if n > 16 << 20 || 8 + n > bytes.len() {
        return Err(e());
    }
    let header: serde_json::Value = serde_json::from_slice(&bytes[8..8 + n]).map_err(|_| e())?;
    let data = &bytes[8 + n..];
    let mut out = HashMap::new();
    for (name, v) in header.as_object().ok_or_else(e)? {
        if name == "__metadata__" {
            continue;
        }
        let shape: Vec<usize> = v["shape"]
            .as_array()
            .ok_or_else(e)?
            .iter()
            .map(|x| x.as_u64().unwrap_or(0) as usize)
            .collect();
        let off = v["data_offsets"].as_array().ok_or_else(e)?;
        let (a, b) = (
            off.first().and_then(|x| x.as_u64()).ok_or_else(e)? as usize,
            off.get(1).and_then(|x| x.as_u64()).ok_or_else(e)? as usize,
        );
        let count = shape
            .iter()
            .try_fold(1usize, |acc, &d| acc.checked_mul(d))
            .ok_or_else(e)?;
        let width = match v["dtype"].as_str() {
            Some("F32") => 4,
            Some("F16") | Some("BF16") => 2,
            _ => return Err(e()),
        };
        if a > b || b > data.len() || b - a != count.checked_mul(width).ok_or_else(e)? {
            return Err(e());
        }
        let raw = &data[a..b];
        let vals: Vec<f32> = match v["dtype"].as_str() {
            Some("F32") => raw
                .as_chunks::<4>()
                .0
                .iter()
                .map(|c| f32::from_le_bytes([c[0], c[1], c[2], c[3]]))
                .collect(),
            Some("F16") => raw
                .as_chunks::<2>()
                .0
                .iter()
                .map(|c| half::f16::from_le_bytes([c[0], c[1]]).to_f32())
                .collect(),
            _ => raw
                .as_chunks::<2>()
                .0
                .iter()
                .map(|c| half::bf16::from_le_bytes([c[0], c[1]]).to_f32())
                .collect(),
        };
        out.insert(name.clone(), T { shape, v: vals });
    }
    Ok(out)
}

/// Checks that every tensor this implementation reads exists with the expected shape (CWE-20 / CWE-1284).
fn validate(w: &HashMap<String, T>) -> Result<(), String> {
    let mut want: Vec<(String, Vec<usize>)> = vec![
        ("stem/w0".into(), vec![3, 3, 3, 32]),
        ("registers".into(), vec![4, 512]),
        ("level_gates".into(), vec![12, 512]),
        ("enc_norm/scale".into(), vec![512]),
        ("dense/coarse/kernel".into(), vec![512, 128]),
        ("dense/mid/kernel".into(), vec![256, 128]),
        ("dense/fine/kernel".into(), vec![128, 128]),
        ("dense/out/kernel".into(), vec![128, 10]),
        ("dense/bias".into(), vec![10]),
        ("dense/final_norm/scale".into(), vec![128]),
        ("dense/neck_dw".into(), vec![3, 3, 1, 128]),
        ("dense/neck_norm/scale".into(), vec![128]),
        ("dense/neck_pw/kernel".into(), vec![128, 128]),
        ("reader/w0".into(), vec![3, 3, 3, 32]),
        ("reader/out/kernel".into(), vec![384, 307]),
        ("reader/out/bias".into(), vec![307]),
        ("reader/final_norm/scale".into(), vec![384]),
    ];
    let ch = [32usize, 64, 128, 256, 512];
    for j in 1..5 {
        want.push((format!("stem/dw_{j}"), vec![3, 3, 1, ch[j - 1]]));
        want.push((format!("stem/pw_{j}/kernel"), vec![ch[j - 1], ch[j]]));
    }
    for (j, c) in ch.iter().enumerate() {
        want.push((format!("stem/norm_{j}/scale"), vec![*c]));
    }
    for b in 0..16 {
        for n in [
            "mix_norm/scale",
            "hconv_norm/scale",
            "mix/b_value",
            "mix/b_gate",
            "grn/gamma",
            "grn/beta",
            "hconv/gate_bias",
        ] {
            want.push((format!("body_{b}/{n}"), vec![512]));
        }
        for n in ["mix/dw_value", "mix/dw_gate", "mix/dw_down"] {
            want.push((format!("body_{b}/{n}"), vec![3, 3, 1, 512]));
        }
        for n in ["gate_conv", "value_conv", "out_conv"] {
            want.push((format!("body_{b}/hconv/{n}"), vec![512, 65]));
        }
    }
    for l in 0..12 {
        let p = format!("top_{l}/");
        for n in [
            "attn_norm/scale",
            "post_attn_norm/scale",
            "hconv_norm/scale",
            "hconv/gate_bias",
        ] {
            want.push((format!("{p}{n}"), vec![512]));
        }
        want.push((format!("{p}attn_gate"), vec![1]));
        for n in ["gate_conv", "value_conv", "out_conv"] {
            want.push((format!("{p}hconv/{n}"), vec![512, 65]));
        }
        for (n, s) in [
            ("q_proj", vec![512, 128]),
            ("k_proj", vec![512, 32]),
            ("v_proj", vec![512, 64]),
            ("gate_proj", vec![512, 256]),
            ("out_proj", vec![256, 512]),
        ] {
            want.push((format!("{p}self_attn/{n}/kernel"), s));
        }
        want.push((format!("{p}self_attn/q_norm/scale"), vec![32]));
        want.push((format!("{p}self_attn/k_norm/scale"), vec![32]));
        want.push((format!("level_norm_{l}/scale"), vec![512]));
    }
    want.push(("dense/edge/kernel".into(), vec![64, 128]));
    for pre in ["proto", "coef"] {
        for i in 0..2 {
            want.push((format!("dense/{pre}_dw_{i}"), vec![3, 3, 1, 128]));
            want.push((format!("dense/{pre}_norm_{i}/scale"), vec![128]));
            want.push((format!("dense/{pre}_pw_{i}/kernel"), vec![128, 128]));
        }
        want.push((format!("dense/{pre}_final_norm/scale"), vec![128]));
    }
    want.push(("dense/protos/kernel".into(), vec![128, 32]));
    want.push(("dense/coef/kernel".into(), vec![128, 32]));
    for i in 0..3 {
        want.push((format!("dense/dw_{i}"), vec![3, 3, 1, 128]));
        want.push((format!("dense/block_norm_{i}/scale"), vec![128]));
        want.push((format!("dense/pw_{i}/kernel"), vec![128, 128]));
    }
    let rc = [32usize, 64, 128, 384];
    for s in 0..3 {
        want.push((format!("reader/dw_{s}"), vec![3, 3, 1, rc[s]]));
        want.push((format!("reader/pw_{s}/kernel"), vec![rc[s], rc[s + 1]]));
    }
    for (s, c) in rc.iter().enumerate() {
        want.push((format!("reader/stage_norm_{s}/scale"), vec![*c]));
    }
    for b in 0..4 {
        want.push((format!("reader/norm_{b}/scale"), vec![384]));
        want.push((format!("reader/mix_{b}"), vec![1, 5, 1, 384]));
        want.push((format!("reader/up_{b}/kernel"), vec![384, 768]));
        want.push((format!("reader/down_{b}/kernel"), vec![384, 384]));
    }
    for (n, s) in want {
        match w.get(&n) {
            Some(t) if t.shape == s => {}
            _ => return Err(bad("mirage-weights-unexpected")),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn charset_matches_release_size_and_order() {
        let cs = mirage_charset();
        assert_eq!(cs.len(), 306);
        assert_eq!(cs[0], '0');
        assert_eq!(cs[10], 'a');
        assert_eq!(cs[36], 'A');
        assert_eq!(cs[94], ' ');
        assert_eq!(cs[95], 'À');
        assert_eq!(cs[285], '€');
        assert_eq!(cs[305], '•');
    }

    #[test]
    fn walsh_sequency_is_self_inverse_and_row1_has_one_sign_change() {
        let mut tmp = vec![0f32; 512];
        let mut e1 = vec![0f32; 512];
        e1[1] = 1.0; // W is symmetric: W e1 = row 1
        walsh_sequency(&mut e1, &mut tmp);
        let changes = e1
            .windows(2)
            .filter(|p| p[0].signum() != p[1].signum())
            .count();
        assert_eq!(changes, 1);
        let mut v: Vec<f32> = (0..512).map(|i| (i as f32 * 0.11).cos()).collect();
        let o = v.clone();
        walsh_sequency(&mut v, &mut tmp);
        walsh_sequency(&mut v, &mut tmp);
        assert!(v.iter().zip(&o).all(|(a, b)| (a - b).abs() < 1e-4));
    }

    #[test]
    fn band_zero_pads_edges() {
        // width-3 band that copies the left neighbour: out[0] must not wrap to u[n-1]
        let u = vec![1.0, 2.0, 3.0, 4.0];
        let w: Vec<f32> = (0..4).flat_map(|_| [1.0, 0.0, 0.0]).collect();
        let mut o = vec![0f32; 4];
        band(&u, &w, 3, &mut o);
        assert_eq!(o, vec![0.0, 1.0, 2.0, 3.0]);
    }

    #[test]
    fn load_refuses_wrong_config_and_missing_files() {
        let d = std::env::temp_dir().join(format!("mirage-cfg-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join("config.json"), br#"{"model_type":"other"}"#).unwrap();
        assert_eq!(
            MirageModel::load(&d, Precision::Float).err().as_deref(),
            Some("mirage-config-unsupported")
        );
        std::fs::remove_dir_all(&d).ok();
        assert!(MirageModel::load(Path::new("/nonexistent-mirage"), Precision::Float).is_err());
    }

    #[test]
    fn safetensors_parser_refuses_bad_offsets() {
        let hdr = br#"{"a":{"dtype":"F32","shape":[4],"data_offsets":[0,8]}}"#;
        let mut b = (hdr.len() as u64).to_le_bytes().to_vec();
        b.extend_from_slice(hdr);
        b.extend_from_slice(&[0u8; 16]);
        assert!(parse_safetensors_f32(&b).is_err());
    }
}
