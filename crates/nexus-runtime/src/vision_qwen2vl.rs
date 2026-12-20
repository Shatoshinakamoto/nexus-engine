// =============================================================================
// File: crates/nexus-runtime/src/vision_qwen2vl.rs
// Purpose: The native Qwen2-VL vision tower (plan stage NRT-5): a ViT with 2-D
//          rotary position embedding and dynamic resolution, plus the 2 x 2
//          patch merger, run in-process on the CPU with candle. It turns one
//          picture into a size-dependent number of soft tokens and reports
//          their grid, which the text engine needs for multimodal RoPE
//          (`engine.rs`, M-RoPE positions of picture tokens).
// Inputs:  The model's own file (validated at load) and RGB8 pixels decoded
//          from a client request (untrusted).
// Outputs: One text-width vector per soft token, and the merged grid
//          `(rows, cols)` (rows * cols vectors, row-major).
// Trust boundary: the pixels come from a client; the weights come from the
//          person's model file. Geometry comes from the manifest, which
//          `VisionSpec::validate` bounded at conversion and is re-checked here.
// Security controls:
//   - CWE-20 / CWE-754: every tensor shape is checked against the spec before
//     any math; a non-finite result is refused.
//   - CWE-400 / NIST SC-5: the picture is resized to at most `image_size^2`
//     pixels (dynamic resolution keeps the aspect ratio but never exceeds the
//     model's nominal pixel budget), so patches, attention memory (one head at
//     a time) and work are bounded whatever the client sends.
//   - CWE-190: resize arithmetic is checked and clamped.
//   - CWE-119: no `unsafe`; candle tensors own their buffers.
// Dependencies: candle-core and candle-nn (already pinned in the workspace),
//          nexus-ollama (`NexusFile`, `VisionSpec`), the bilinear resize of
//          `vision_gemma3`.
// Reference semantics: Hugging Face `Qwen2VisionTransformerPretrainedModel`,
//          `Qwen2VLImageProcessor.smart_resize` and llama.cpp clip
//          `PROJECTOR_TYPE_QWEN2VL`, read as specifications only.
// Qwen2.5-VL (PRC-18, projector `qwen2.5vl_merger`): the same tower with
//          RMSNorm (weight only) block and merger norms, a SwiGLU MLP with
//          biases, and window attention: blocks with `(i + 1) % n_wa_pattern
//          != 0` attend only inside 112-pixel windows (4 x 4 merged tokens).
//          Hugging Face reorders tokens window by window and back; masking in
//          the original order gives the same sums (attention is permutation
//          equivariant), so no reordering is done here
//          (`Qwen2_5_VisionTransformerPretrainedModel`, llama.cpp `qwen2vl.cpp`).
// Qwen3-VL (PRC-18, projector `qwen3vl_merger`): 16-pixel patches with a
//          bias, learned positions on a 48 x 48 grid bilinearly resized (align
//          corners) to the picture's patch grid, LayerNorm blocks with a fused
//          QKV and a tanh-GELU MLP, the Qwen2-VL merger, and DeepStack: the
//          outputs of a few blocks each go through their own merger (LayerNorm
//          over the merged 4h vector) and are returned per text layer, to be
//          added to the residual stream of the first text layers
//          (`Qwen3VLVisionModel`, `fast_pos_embed_interpolate`,
//          `Qwen3VLVisionPatchMerger`; llama.cpp `qwen3vl.cpp`).
// =============================================================================

use crate::error::{Result, RuntimeError};
use crate::image_codec::Rgb;
use crate::vision_gemma3::resize_triangle;
use candle_core::{DType, Device, Tensor};
use nexus_ollama::{NexusFile, VisionSpec};

/// Patches per merged token side (Qwen2-VL `spatial_merge_size`).
const MERGE: usize = 2;
/// Smallest picture area after resizing (Qwen2-VL `min_pixels`, 56 x 56).
const MIN_PIXELS: usize = 56 * 56;
/// Qwen3-VL's smallest picture area (`size.shortest_edge` of its image processor, 256 x 256).
const MIN_PIXELS_V3: usize = 65_536;
/// Rotary base of the vision tower (`VisionRotaryEmbedding`, theta 10000).
const VISION_ROPE_THETA: f64 = 10_000.0;

struct Block {
    ln1_w: Tensor,
    /// LayerNorm bias (Qwen2-VL); `None` for Qwen2.5-VL's RMSNorm.
    ln1_b: Option<Tensor>,
    q_w: Tensor,
    q_b: Tensor,
    k_w: Tensor,
    k_b: Tensor,
    v_w: Tensor,
    v_b: Tensor,
    o_w: Tensor,
    o_b: Tensor,
    ln2_w: Tensor,
    ln2_b: Option<Tensor>,
    /// Qwen2.5-VL SwiGLU gate `[ff, hidden]` and bias: `down(silu(gate x) * up x)`. `None`: QuickGELU MLP.
    gate: Option<(Tensor, Tensor)>,
    /// fc1 (Qwen2.5-VL: up) `[ff, hidden]`, fc2 (down) `[hidden, ff]` (matched by shape for Qwen2-VL).
    fc1_w: Tensor,
    fc1_b: Tensor,
    fc2_w: Tensor,
    fc2_b: Tensor,
}

/// One Qwen3-VL DeepStack merger (PRC-18): LayerNorm over the merged `4h` vector, Linear, exact GELU, Linear.
struct DeepstackMerger {
    /// Vision block whose output this merger reads.
    layer: usize,
    norm_w: Tensor,
    norm_b: Tensor,
    fc1_w: Tensor,
    fc1_b: Tensor,
    fc2_w: Tensor,
    fc2_b: Tensor,
}

/// Qwen3-VL extras (PRC-18): patch bias, learned position grid, tanh-GELU MLP, DeepStack mergers.
struct V3 {
    patch_b: Tensor,
    /// Learned positions `[side * side, hidden]` (row-major over a `side x side` grid).
    pos: Vec<f32>,
    side: usize,
    deepstack: Vec<DeepstackMerger>,
}

/// The loaded Qwen2-VL vision tower and merger (f32 on the CPU).
pub struct Qwen2VlVision {
    spec: VisionSpec,
    device: Device,
    /// Patch embedding `[hidden, 3 * p * p]`: the two temporal kernels summed (a still picture is the same frame
    /// twice, Qwen2-VL `temporal_patch_size` 2), so one 2-D convolution gives the same result.
    patch_w: Tensor,
    blocks: Vec<Block>,
    ln_q_w: Tensor,
    /// `None` for Qwen2.5-VL (RMSNorm).
    ln_q_b: Option<Tensor>,
    /// Qwen2.5-VL: full attention every `n`-th block, windows elsewhere.
    window_pattern: Option<usize>,
    mlp0_w: Tensor,
    mlp0_b: Tensor,
    mlp2_w: Tensor,
    mlp2_b: Tensor,
    /// Qwen3-VL only.
    v3: Option<V3>,
}

/// One encoded picture: soft tokens, merged grid `(rows, cols)` and, for Qwen3-VL, one token list per DeepStack
/// layer (empty otherwise).
pub type EncodedPicture = (Vec<Vec<f32>>, (usize, usize), Vec<Vec<Vec<f32>>>);
/// [`EncodedPicture`] with the grid optional (fixed-size towers have none).
pub type EncodedPictureOpt = (Vec<Vec<f32>>, Option<(usize, usize)>, Vec<Vec<Vec<f32>>>);

fn ce(e: candle_core::Error) -> RuntimeError {
    RuntimeError::Format(format!("vision encoder: {e}"))
}

/// Qwen2-VL `smart_resize`: the picture's height and width rounded to multiples of `factor`, scaled down (or up) to
/// keep the area within `min_pixels..=max_pixels` while keeping the aspect ratio. Returns `(height, width)`.
///
/// # Security
/// Inputs are bounded by the decoder; results are clamped to at least one `factor` per side and to the pixel
/// budget, so a hostile aspect ratio cannot produce an unbounded grid (CWE-190, CWE-400).
pub fn smart_resize(
    height: usize,
    width: usize,
    factor: usize,
    max_pixels: usize,
) -> Result<(usize, usize)> {
    smart_resize_min(height, width, factor, MIN_PIXELS, max_pixels)
}

/// [`smart_resize`] with an explicit smallest area (Qwen3-VL: 256 x 256).
pub fn smart_resize_min(
    height: usize,
    width: usize,
    factor: usize,
    min_pixels: usize,
    max_pixels: usize,
) -> Result<(usize, usize)> {
    if height == 0 || width == 0 || factor == 0 || max_pixels < factor * factor {
        return Err(RuntimeError::InvalidInput("picture has no pixels".into()));
    }
    // SECURITY: Qwen2-VL refuses aspect ratios above 200; so do we, instead of producing a one-patch-wide strip.
    if height.max(width) > 200 * height.min(width) {
        return Err(RuntimeError::InvalidInput(
            "picture aspect ratio is above 200".into(),
        ));
    }
    let (h, w, f) = (height as f64, width as f64, factor as f64);
    let round = |x: f64| ((x / f).round() * f).max(f);
    let (mut hb, mut wb) = (round(h), round(w));
    if hb * wb > max_pixels as f64 {
        let beta = (h * w / max_pixels as f64).sqrt();
        hb = ((h / beta / f).floor() * f).max(f);
        wb = ((w / beta / f).floor() * f).max(f);
    } else if hb * wb < min_pixels as f64 {
        let beta = (min_pixels as f64 / (h * w)).sqrt();
        hb = (h * beta / f).ceil() * f;
        wb = (w * beta / f).ceil() * f;
    }
    let (hb, wb) = (hb as usize, wb as usize);
    // SECURITY: a final hard cap, whatever the rounding did (CWE-400).
    if hb * wb > max_pixels.max(min_pixels) + 2 * factor * factor.max(hb.max(wb)) {
        return Err(RuntimeError::InvalidInput(
            "picture size is outside the encoder budget".into(),
        ));
    }
    Ok((hb, wb))
}

impl Qwen2VlVision {
    /// Builds the tower from the `v.*` / `mm.*` tensors of `file`.
    ///
    /// # Errors
    /// A missing tensor or a shape that differs from `spec` (fail closed, CWE-754). Loading needs about
    /// `4 * params` bytes of RAM (Qwen2-VL-2B: ~2.7 GB), so it happens on the first picture only.
    pub fn load(file: &NexusFile, spec: &VisionSpec, text_hidden: usize) -> Result<Self> {
        // SECURITY: re-check the manifest geometry (CWE-400).
        spec.validate(text_hidden)
            .map_err(|e| RuntimeError::Format(format!("vision encoder: {e}")))?;
        let v25 = spec.projector == "qwen2.5vl_merger";
        let is_v3 = spec.projector == "qwen3vl_merger";
        if !(v25 || is_v3 || spec.projector == "qwen2vl_merger")
            || spec.merge_factor() != MERGE
            || !spec.hidden.is_multiple_of(spec.heads)
        {
            return Err(RuntimeError::Format(
                "vision encoder: not a Qwen2-VL merger geometry".into(),
            ));
        }
        let head_dim = spec.hidden / spec.heads;
        if !head_dim.is_multiple_of(4) {
            return Err(RuntimeError::Format(
                "vision encoder: head size must split into 2-D rotary halves".into(),
            ));
        }
        let device = Device::Cpu;
        let (h, f, p) = (spec.hidden, spec.ff, spec.patch_size);
        let m = h * MERGE * MERGE;
        let get = |name: &str, shape: &[usize]| -> Result<Tensor> {
            let entry = file.tensor_entry(name).ok_or_else(|| {
                RuntimeError::Format(format!("vision encoder: missing tensor '{name}'"))
            })?;
            if entry.shape != shape {
                return Err(RuntimeError::Format(format!(
                    "vision encoder: tensor '{name}' has shape {:?}, expected {shape:?}",
                    entry.shape
                )));
            }
            Tensor::from_vec(file.read_tensor_f32_entry(entry)?, shape, &device).map_err(ce)
        };
        let patch_w = get("v.patch_embd.weight", &[h, 3, p, p])?
            .add(&get("v.patch_embd.weight.1", &[h, 3, p, p])?)
            .and_then(|t| t.reshape((h, 3 * p * p)))
            .map_err(ce)?;
        let mut blocks = Vec::with_capacity(spec.layers);
        for i in 0..spec.layers {
            let t = |s: &str, shape: &[usize]| get(&format!("v.blk.{i}.{s}"), shape);
            if is_v3 {
                // Qwen3-VL: one fused QKV matrix `[3h, h]` (rows q, then k, then v) and an up / down GELU MLP.
                let qkv_w = t("attn_qkv.weight", &[3 * h, h])?;
                let qkv_b = t("attn_qkv.bias", &[3 * h])?;
                let part = |x: &Tensor, k: usize| {
                    x.narrow(0, k * h, h)
                        .and_then(|t| t.contiguous())
                        .map_err(ce)
                };
                blocks.push(Block {
                    ln1_w: t("ln1.weight", &[h])?,
                    ln1_b: Some(t("ln1.bias", &[h])?),
                    q_w: part(&qkv_w, 0)?,
                    q_b: part(&qkv_b, 0)?,
                    k_w: part(&qkv_w, 1)?,
                    k_b: part(&qkv_b, 1)?,
                    v_w: part(&qkv_w, 2)?,
                    v_b: part(&qkv_b, 2)?,
                    o_w: t("attn_out.weight", &[h, h])?,
                    o_b: t("attn_out.bias", &[h])?,
                    ln2_w: t("ln2.weight", &[h])?,
                    ln2_b: Some(t("ln2.bias", &[h])?),
                    gate: None,
                    fc1_w: t("ffn_up.weight", &[f, h])?,
                    fc1_b: t("ffn_up.bias", &[f])?,
                    fc2_w: t("ffn_down.weight", &[h, f])?,
                    fc2_b: t("ffn_down.bias", &[h])?,
                });
                continue;
            }
            // Exporters disagree on which MLP matrix is `ffn_up`; the one with `ff` rows is fc1. Qwen2.5-VL names
            // all three SwiGLU matrices, so no guessing there.
            let up_is_fc1 = v25
                || file
                    .tensor_entry(&format!("v.blk.{i}.ffn_up.weight"))
                    .is_some_and(|e| e.shape == [f, h]);
            let (a, b) = if up_is_fc1 {
                ("ffn_up", "ffn_down")
            } else {
                ("ffn_down", "ffn_up")
            };
            let opt = |s: &str| if v25 { Ok(None) } else { t(s, &[h]).map(Some) };
            blocks.push(Block {
                ln1_w: t("ln1.weight", &[h])?,
                ln1_b: opt("ln1.bias")?,
                q_w: t("attn_q.weight", &[h, h])?,
                q_b: t("attn_q.bias", &[h])?,
                k_w: t("attn_k.weight", &[h, h])?,
                k_b: t("attn_k.bias", &[h])?,
                v_w: t("attn_v.weight", &[h, h])?,
                v_b: t("attn_v.bias", &[h])?,
                o_w: t("attn_out.weight", &[h, h])?,
                o_b: t("attn_out.bias", &[h])?,
                ln2_w: t("ln2.weight", &[h])?,
                ln2_b: opt("ln2.bias")?,
                gate: if v25 {
                    Some((t("ffn_gate.weight", &[f, h])?, t("ffn_gate.bias", &[f])?))
                } else {
                    None
                },
                fc1_w: t(&format!("{a}.weight"), &[f, h])?,
                fc1_b: t(&format!("{a}.bias"), &[f])?,
                fc2_w: t(&format!("{b}.weight"), &[h, f])?,
                fc2_b: t(&format!("{b}.bias"), &[h])?,
            });
        }
        let v3 = if is_v3 {
            let side = spec.image_size / p;
            let pos_entry = file
                .tensor_entry("v.position_embd.weight")
                .filter(|e| e.shape == [side * side, h])
                .ok_or_else(|| {
                    RuntimeError::Format(
                        "vision encoder: bad or missing 'v.position_embd.weight'".into(),
                    )
                })?;
            let mut deepstack = Vec::with_capacity(spec.deepstack.len());
            for &layer in &spec.deepstack {
                let t = |s: &str, shape: &[usize]| get(&format!("v.deepstack.{layer}.{s}"), shape);
                deepstack.push(DeepstackMerger {
                    layer,
                    norm_w: t("norm.weight", &[m])?,
                    norm_b: t("norm.bias", &[m])?,
                    fc1_w: t("fc1.weight", &[m, m])?,
                    fc1_b: t("fc1.bias", &[m])?,
                    fc2_w: t("fc2.weight", &[spec.projection_dim, m])?,
                    fc2_b: t("fc2.bias", &[spec.projection_dim])?,
                });
            }
            Some(V3 {
                patch_b: get("v.patch_embd.bias", &[h])?,
                pos: file.read_tensor_f32_entry(pos_entry)?,
                side,
                deepstack,
            })
        } else {
            None
        };
        Ok(Self {
            v3,
            spec: spec.clone(),
            patch_w,
            blocks,
            ln_q_w: get("v.post_ln.weight", &[h])?,
            ln_q_b: if v25 {
                None
            } else {
                Some(get("v.post_ln.bias", &[h])?)
            },
            window_pattern: spec.window_pattern.filter(|_| v25),
            mlp0_w: get("mm.0.weight", &[m, m])?,
            mlp0_b: get("mm.0.bias", &[m])?,
            mlp2_w: get("mm.2.weight", &[spec.projection_dim, m])?,
            mlp2_b: get("mm.2.bias", &[spec.projection_dim])?,
            device,
        })
    }

    /// Whether this tower returns DeepStack features (Qwen3-VL, PRC-18).
    pub fn has_deepstack(&self) -> bool {
        self.v3.as_ref().is_some_and(|v| !v.deepstack.is_empty())
    }

    /// The pixel budget: the picture is resized to at most `image_size^2` pixels (Qwen2-VL-2B in llama.cpp: 560^2,
    /// 400 tokens).
    pub fn max_pixels(&self) -> usize {
        self.spec.image_size * self.spec.image_size
    }

    /// Merged grid `(rows, cols)` a picture of `width x height` becomes; `rows * cols` soft tokens.
    pub fn grid_for(&self, width: usize, height: usize) -> Result<(usize, usize)> {
        let factor = self.spec.patch_size * MERGE;
        let min = if self.v3.is_some() {
            MIN_PIXELS_V3
        } else {
            MIN_PIXELS
        };
        let (hb, wb) = smart_resize_min(height, width, factor, min, self.max_pixels())?;
        Ok((hb / factor, wb / factor))
    }

    /// Encodes one picture into soft tokens of the text width, row-major over the merged grid, and returns the
    /// grid `(rows, cols)`.
    ///
    /// # Security
    /// Pixel budget enforced by [`smart_resize`]; shapes were checked at load (CWE-20, CWE-400).
    pub fn encode(&self, img: &Rgb) -> Result<(Vec<Vec<f32>>, (usize, usize))> {
        self.encode_full(img).map(|(t, g, _)| (t, g))
    }

    /// [`Self::encode`] plus the Qwen3-VL DeepStack token lists (one per DeepStack layer, each `rows * cols` text-
    /// width vectors in the same order as the soft tokens; empty for the other towers).
    ///
    /// # Security
    /// As [`Self::encode`]; DeepStack outputs are checked for non-finite values too (CWE-754).
    pub fn encode_full(&self, img: &Rgb) -> Result<EncodedPicture> {
        let sp = &self.spec;
        let (p, h) = (sp.patch_size, sp.hidden);
        let (rows, cols) = self.grid_for(img.width as usize, img.height as usize)?;
        let (gh, gw) = (rows * MERGE, cols * MERGE);
        let (ph, pw) = (gh * p, gw * p);
        let resized = resize_triangle(img, pw, ph)?;
        // Patches in merge-window order (row block, col block, row in window, col in window), each flattened as
        // (c, ky, kx), the layout of the conv weight; normalised with the CLIP mean / std after `/ 255`.
        let n = gh * gw;
        let mut patches = vec![0.0f32; n * 3 * p * p];
        let mut pos = Vec::with_capacity(n);
        let mut idx = 0usize;
        for br in 0..rows {
            for bc in 0..cols {
                for wr in 0..MERGE {
                    for wc in 0..MERGE {
                        let (py, px) = (br * MERGE + wr, bc * MERGE + wc);
                        pos.push((py, px));
                        let row = &mut patches[idx * 3 * p * p..][..3 * p * p];
                        for c in 0..3 {
                            for ky in 0..p {
                                for kx in 0..p {
                                    let v =
                                        resized[((py * p + ky) * pw + px * p + kx) * 3 + c] / 255.0;
                                    row[(c * p + ky) * p + kx] =
                                        (v - sp.image_mean[c]) / sp.image_std[c];
                                }
                            }
                        }
                        idx += 1;
                    }
                }
            }
        }
        let dev = &self.device;
        let mut x = Tensor::from_vec(patches, (n, 3 * p * p), dev)
            .and_then(|t| t.matmul(&self.patch_w.t()?))
            .map_err(ce)?;
        if let Some(v3) = &self.v3 {
            // Patch bias, then the learned grid resized bilinearly to `gh x gw` with aligned corners (Hugging Face
            // `fast_pos_embed_interpolate`: linspace(0, side - 1, n), floor / floor + 1 clipped, weighted sum).
            let lin = |count: usize, i: usize| -> f64 {
                if count <= 1 {
                    0.0
                } else {
                    i as f64 * (v3.side - 1) as f64 / (count - 1) as f64
                }
            };
            let mut pe = vec![0.0f32; n * h];
            for (t, &(py, px)) in pos.iter().enumerate() {
                let (fy, fx) = (lin(gh, py), lin(gw, px));
                let (y0, x0) = (fy.floor() as usize, fx.floor() as usize);
                let (y1, x1) = ((y0 + 1).min(v3.side - 1), (x0 + 1).min(v3.side - 1));
                let (dy, dx) = (fy - y0 as f64, fx - x0 as f64);
                let taps = [
                    (y0 * v3.side + x0, (1.0 - dy) * (1.0 - dx)),
                    (y0 * v3.side + x1, (1.0 - dy) * dx),
                    (y1 * v3.side + x0, dy * (1.0 - dx)),
                    (y1 * v3.side + x1, dy * dx),
                ];
                let row = &mut pe[t * h..(t + 1) * h];
                for (idx, wgt) in taps {
                    let src = &v3.pos[idx * h..(idx + 1) * h];
                    row.iter_mut()
                        .zip(src)
                        .for_each(|(o, s)| *o += (wgt * *s as f64) as f32);
                }
            }
            let pe = Tensor::from_vec(pe, (n, h), dev).map_err(ce)?;
            x = x
                .broadcast_add(&v3.patch_b)
                .and_then(|t| t.add(&pe))
                .map_err(ce)?;
        }
        let mut deep: Vec<Vec<Vec<f32>>> = Vec::new();
        // 2-D rotary tables: head_dim / 2 rotary pairs, the first half rotated by the patch row, the second half by
        // the patch column (`VisionRotaryEmbedding(head_dim / 2)`, split-half pairing over the whole head).
        let heads = sp.heads;
        let hd = h / heads;
        let half = hd / 2;
        let quarter = half / 2;
        let mut cos = vec![0.0f32; n * hd];
        let mut sin = vec![0.0f32; n * hd];
        for (t, &(py, px)) in pos.iter().enumerate() {
            for i in 0..half {
                let (coord, j) = if i < quarter {
                    (py, i)
                } else {
                    (px, i - quarter)
                };
                let inv = 1.0 / VISION_ROPE_THETA.powf((2 * j) as f64 / half as f64);
                let ang = coord as f64 * inv;
                for k in [i, i + half] {
                    cos[t * hd + k] = ang.cos() as f32;
                    sin[t * hd + k] = ang.sin() as f32;
                }
            }
        }
        let cos = Tensor::from_vec(cos, (n, hd), dev).map_err(ce)?;
        let sin = Tensor::from_vec(sin, (n, hd), dev).map_err(ce)?;
        let rope = |x: &Tensor| -> Result<Tensor> {
            // x * cos + rotate_half(x) * sin, rotate_half([a | b]) = [-b | a].
            let a = x.narrow(1, 0, half).map_err(ce)?;
            let b = x.narrow(1, half, half).map_err(ce)?;
            let rot = Tensor::cat(&[&b.neg().map_err(ce)?, &a], 1).map_err(ce)?;
            x.mul(&cos).and_then(|t| t.add(&rot.mul(&sin)?)).map_err(ce)
        };
        let scale = 1.0 / (hd as f64).sqrt();
        let eps = sp.eps;
        // LayerNorm with a bias (Qwen2-VL) or RMSNorm without (Qwen2.5-VL).
        let norm = |x: &Tensor, w: &Tensor, b: &Option<Tensor>| -> Result<Tensor> {
            match b {
                Some(b) => candle_nn::ops::layer_norm(x, w, b, eps).map_err(ce),
                None => candle_nn::ops::rms_norm(x, w, eps).map_err(ce),
            }
        };
        // Qwen2.5-VL window mask over patches in merge-window order: patch t belongs to merged token t / 4 at
        // (t / 4 / cols, t / 4 % cols); two patches see each other only inside the same window of `win` x `win`
        // merged tokens (llama.cpp `qwen2vl.cpp` window_mask; HF `get_window_index`).
        let window_mask = match self.window_pattern {
            Some(_) => {
                let win = sp.window_tokens();
                let wid = |t: usize| {
                    let tok = t / (MERGE * MERGE);
                    ((tok / cols) / win, (tok % cols) / win)
                };
                let ids: Vec<(usize, usize)> = (0..n).map(wid).collect();
                let mut m = vec![0f32; n * n];
                for (i, a) in ids.iter().enumerate() {
                    for (j, b) in ids.iter().enumerate() {
                        if a != b {
                            m[i * n + j] = f32::NEG_INFINITY;
                        }
                    }
                }
                Some(Tensor::from_vec(m, (n, n), dev).map_err(ce)?)
            }
            None => None,
        };
        for (bi, b) in self.blocks.iter().enumerate() {
            // SECURITY: the pattern was bounded by VisionSpec::validate (1..=layers), so no division by zero.
            let mask = match (self.window_pattern, &window_mask) {
                (Some(nw), Some(m)) if (bi + 1) % nw != 0 => Some(m),
                _ => None,
            };
            let y = norm(&x, &b.ln1_w, &b.ln1_b)?;
            let lin = |w: &Tensor, bias: &Tensor| -> Result<Tensor> {
                y.matmul(&w.t().map_err(ce)?)
                    .and_then(|t| t.broadcast_add(bias))
                    .map_err(ce)
            };
            let q = lin(&b.q_w, &b.q_b)?;
            let k = lin(&b.k_w, &b.k_b)?;
            let v = lin(&b.v_w, &b.v_b)?;
            // One head at a time keeps the score matrix at n x n floats (CWE-400).
            let mut outs = Vec::with_capacity(heads);
            for hi in 0..heads {
                let qh = rope(
                    &q.narrow(1, hi * hd, hd)
                        .map_err(ce)?
                        .contiguous()
                        .map_err(ce)?,
                )?;
                let kh = rope(
                    &k.narrow(1, hi * hd, hd)
                        .map_err(ce)?
                        .contiguous()
                        .map_err(ce)?,
                )?;
                let vh = v
                    .narrow(1, hi * hd, hd)
                    .and_then(|t| t.contiguous())
                    .map_err(ce)?;
                let mut scores = qh
                    .matmul(&kh.t().map_err(ce)?.contiguous().map_err(ce)?)
                    .and_then(|t| t.affine(scale, 0.0))
                    .map_err(ce)?;
                if let Some(m) = mask {
                    scores = scores.add(m).map_err(ce)?;
                }
                let probs = candle_nn::ops::softmax_last_dim(&scores).map_err(ce)?;
                outs.push(probs.matmul(&vh).map_err(ce)?);
            }
            let attn = Tensor::cat(&outs, 1).map_err(ce)?;
            let o = attn
                .matmul(&b.o_w.t().map_err(ce)?)
                .and_then(|t| t.broadcast_add(&b.o_b))
                .map_err(ce)?;
            x = x.add(&o).map_err(ce)?;
            // MLP: fc1, QuickGELU (x * sigmoid(1.702 x), Qwen2-VL `quick_gelu`), fc2; or Qwen2.5-VL SwiGLU
            // `down(silu(gate y) * up y)`.
            let y = norm(&x, &b.ln2_w, &b.ln2_b)?;
            let u = y
                .matmul(&b.fc1_w.t().map_err(ce)?)
                .and_then(|t| t.broadcast_add(&b.fc1_b))
                .map_err(ce)?;
            let u = match &b.gate {
                Some((gw, gb)) => {
                    let g = y
                        .matmul(&gw.t().map_err(ce)?)
                        .and_then(|t| t.broadcast_add(gb))
                        .map_err(ce)?;
                    candle_nn::ops::silu(&g)
                        .and_then(|g| g.mul(&u))
                        .map_err(ce)?
                }
                // Qwen3-VL: tanh-approximated GELU (`gelu_pytorch_tanh`).
                None if self.v3.is_some() => u.gelu().map_err(ce)?,
                None => u
                    .mul(&candle_nn::ops::sigmoid(&u.affine(1.702, 0.0).map_err(ce)?).map_err(ce)?)
                    .map_err(ce)?,
            };
            let d = u
                .matmul(&b.fc2_w.t().map_err(ce)?)
                .and_then(|t| t.broadcast_add(&b.fc2_b))
                .map_err(ce)?;
            x = x.add(&d).map_err(ce)?;
            // Qwen3-VL DeepStack: this block's output, 2 x 2 merged (patches are already in merge order), through
            // its own merger: LayerNorm(4h), Linear, exact GELU, Linear.
            if let Some(ds) = self
                .v3
                .as_ref()
                .and_then(|v| v.deepstack.iter().find(|d| d.layer == bi))
            {
                let f = x
                    .reshape((rows * cols, MERGE * MERGE * h))
                    .and_then(|t| candle_nn::ops::layer_norm(&t, &ds.norm_w, &ds.norm_b, eps))
                    .and_then(|t| t.matmul(&ds.fc1_w.t()?))
                    .and_then(|t| t.broadcast_add(&ds.fc1_b))
                    .and_then(|t| t.gelu_erf())
                    .and_then(|t| t.matmul(&ds.fc2_w.t()?))
                    .and_then(|t| t.broadcast_add(&ds.fc2_b))
                    .map_err(ce)?;
                deep.push(f.to_vec2().map_err(ce)?);
            }
        }
        // Merger: LayerNorm per patch, the 2 x 2 window's four patches (already consecutive) concatenated, then
        // Linear, exact (erf) GELU, Linear.
        let x = norm(&x, &self.ln_q_w, &self.ln_q_b)?
            .reshape((rows * cols, MERGE * MERGE * h))
            .and_then(|t| t.matmul(&self.mlp0_w.t()?))
            .and_then(|t| t.broadcast_add(&self.mlp0_b))
            .and_then(|t| t.gelu_erf())
            .and_then(|t| t.matmul(&self.mlp2_w.t()?))
            .and_then(|t| t.broadcast_add(&self.mlp2_b))
            .and_then(|t| t.to_dtype(DType::F32))
            .map_err(ce)?;
        let out: Vec<Vec<f32>> = x.to_vec2().map_err(ce)?;
        // SECURITY: refuse non-finite output instead of feeding NaN/inf into the text model (CWE-754).
        if out
            .iter()
            .chain(deep.iter().flatten())
            .flatten()
            .any(|v| !v.is_finite())
        {
            return Err(RuntimeError::Format(
                "vision encoder produced non-finite values".into(),
            ));
        }
        Ok((out, (rows, cols), deep))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `smart_resize` keeps multiples of the factor, the aspect ratio roughly, and the pixel budget.
    #[test]
    fn smart_resize_rounds_and_caps() {
        // 640 x 480 under a 560^2 budget: scaled down, multiples of 28.
        let (h, w) = smart_resize(480, 640, 28, 560 * 560).unwrap();
        assert_eq!((h % 28, w % 28), (0, 0));
        assert!(h * w <= 560 * 560, "{h}x{w}");
        assert!(w > h);
        // A tiny picture is scaled up to the minimum area.
        let (h, w) = smart_resize(10, 10, 28, 560 * 560).unwrap();
        assert!(h * w >= MIN_PIXELS && h % 28 == 0 && w % 28 == 0);
        // Already a multiple and within budget: unchanged.
        assert_eq!(smart_resize(280, 560, 28, 560 * 560).unwrap(), (280, 560));
        // A hostile strip is refused, not turned into a huge grid.
        assert!(smart_resize(1, 4096, 28, 560 * 560).is_err());
        assert!(smart_resize(0, 10, 28, 560 * 560).is_err());
    }
}
