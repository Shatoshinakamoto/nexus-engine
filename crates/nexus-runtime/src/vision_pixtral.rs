// =============================================================================
// File: crates/nexus-runtime/src/vision_pixtral.rs
// Purpose: The native Pixtral vision tower (PRC-18, NRT-5 leftover): a ViT
//          with axial 2-D rotary positions over a size-dependent patch grid
//          (no patch merging), RMSNorm blocks with a SwiGLU MLP, and the
//          two-layer GELU projector into the text model. Each patch row is
//          followed by the `[IMG_BREAK]` embedding except the last, exactly as
//          the prompt lays out `[IMG]...[IMG_BREAK]...` (the closing
//          `[IMG_END]` is an ordinary text token after the span).
// Inputs:  The model's own file (validated at load) and RGB8 pixels decoded
//          from a client request (untrusted).
// Outputs: One text-width vector per span position (`rows * cols + rows - 1`)
//          and the patch grid `(rows, cols)`.
// Trust boundary: the pixels come from a client; the weights come from the
//          person's model file. Geometry comes from the manifest, which
//          `VisionSpec::validate` bounded at conversion and is re-checked here.
// Security controls:
//   - CWE-400 / NIST SC-5: the picture's longest edge is at most
//     `image_size` (1024) and the span at most `MAX_SPAN` positions (the
//     engine's embedding-block limit), so patches and attention memory (one
//     head at a time) are bounded whatever the client sends.
//   - CWE-20 / CWE-754: every tensor shape is checked against the spec before
//     any math; a non-finite result is refused.
//   - CWE-190: resize arithmetic is checked and clamped.
//   - CWE-119: no `unsafe`; candle tensors own their buffers.
// Dependencies: candle-core and candle-nn (already pinned in the workspace),
//          nexus-ollama (`NexusFile`, `VisionSpec`), the bilinear resize of
//          `vision_gemma3`.
// Reference semantics: Hugging Face `PixtralVisionModel`,
//          `PixtralVisionRotaryEmbedding`, `PixtralImageProcessor`
//          (`get_resize_output_image_size`), `PixtralProcessor` (row layout)
//          and `LlavaMultiModalProjector`; llama.cpp clip `pixtral.cpp`. Read as
//          specifications only.
// =============================================================================

use crate::error::{Result, RuntimeError};
use crate::image_codec::Rgb;
use crate::vision_gemma3::resize_triangle;
use candle_core::{Device, Tensor};
use nexus_ollama::{NexusFile, VisionSpec};

/// Rotary base of the Pixtral vision tower.
const ROPE_THETA: f64 = 10_000.0;
/// Most span positions one picture may take (the engine's embedding-block limit, CWE-400).
pub const MAX_SPAN: usize = 4096;

struct Block {
    attn_norm: Tensor,
    q_w: Tensor,
    k_w: Tensor,
    v_w: Tensor,
    o_w: Tensor,
    ffn_norm: Tensor,
    gate_w: Tensor,
    up_w: Tensor,
    down_w: Tensor,
}

/// The loaded Pixtral vision tower and projector (f32 on the CPU).
pub struct PixtralVision {
    spec: VisionSpec,
    device: Device,
    /// Patch convolution `[hidden, 3 * p * p]` (no bias).
    patch_w: Tensor,
    pre_ln: Tensor,
    blocks: Vec<Block>,
    mm1_w: Tensor,
    mm1_b: Tensor,
    mm2_w: Tensor,
    mm2_b: Tensor,
    /// `[IMG_BREAK]` embedding of the text model (one text-width vector).
    img_break: Vec<f32>,
}

fn ce(e: candle_core::Error) -> RuntimeError {
    RuntimeError::Format(format!("vision encoder: {e}"))
}

/// Pixtral's output size for a `width x height` picture with longest edge `max_edge` and patch side `p`: scaled
/// down (floor) when the longest edge is too long, then each side rounded UP to whole patches (Hugging Face
/// `get_resize_output_image_size`). Returns the patch grid `(rows, cols)`.
///
/// # Security
/// Zero sizes and aspect ratios above 200 are refused (CWE-20); the grid is at most `max_edge / p` per side
/// (CWE-400).
pub fn pixtral_grid(width: usize, height: usize, max_edge: usize, p: usize) -> Result<(usize, usize)> {
    if width == 0 || height == 0 || p == 0 || max_edge < p {
        return Err(RuntimeError::InvalidInput("picture has no pixels".into()));
    }
    if height.max(width) > 200 * height.min(width) {
        return Err(RuntimeError::InvalidInput("picture aspect ratio is above 200".into()));
    }
    let ratio = (height as f64 / max_edge as f64).max(width as f64 / max_edge as f64);
    let (mut h, mut w) = (height, width);
    if ratio > 1.0 {
        h = ((height as f64 / ratio).floor() as usize).max(1);
        w = ((width as f64 / ratio).floor() as usize).max(1);
    }
    Ok(((h - 1) / p + 1, (w - 1) / p + 1))
}

impl PixtralVision {
    /// Builds the tower from the `v.*` / `mm.*` tensors of `file`.
    ///
    /// # Errors
    /// A missing tensor or a shape that differs from `spec` (fail closed, CWE-754). Loading needs about
    /// `4 * params` bytes of RAM (Pixtral 12B's 0.4B tower: ~1.7 GB), so it happens on the first picture only.
    pub fn load(file: &NexusFile, spec: &VisionSpec, text_hidden: usize) -> Result<Self> {
        // SECURITY: re-check the manifest geometry (CWE-400).
        spec.validate(text_hidden).map_err(|e| RuntimeError::Format(format!("vision encoder: {e}")))?;
        if spec.projector != "pixtral" || spec.hidden % spec.heads != 0 || (spec.hidden / spec.heads) % 4 != 0 {
            return Err(RuntimeError::Format("vision encoder: not a Pixtral geometry".into()));
        }
        let device = Device::Cpu;
        let (h, f, p) = (spec.hidden, spec.ff, spec.patch_size);
        let get = |name: &str, shape: &[usize]| -> Result<Tensor> {
            let entry = file
                .tensor_entry(name)
                .ok_or_else(|| RuntimeError::Format(format!("vision encoder: missing tensor '{name}'")))?;
            if entry.shape != shape {
                return Err(RuntimeError::Format(format!(
                    "vision encoder: tensor '{name}' has shape {:?}, expected {shape:?}",
                    entry.shape
                )));
            }
            Tensor::from_vec(file.read_tensor_f32_entry(entry)?, shape, &device).map_err(ce)
        };
        let mut blocks = Vec::with_capacity(spec.layers);
        for i in 0..spec.layers {
            let t = |s: &str, shape: &[usize]| get(&format!("v.blk.{i}.{s}"), shape);
            blocks.push(Block {
                attn_norm: t("ln1.weight", &[h])?,
                q_w: t("attn_q.weight", &[h, h])?,
                k_w: t("attn_k.weight", &[h, h])?,
                v_w: t("attn_v.weight", &[h, h])?,
                o_w: t("attn_out.weight", &[h, h])?,
                ffn_norm: t("ln2.weight", &[h])?,
                gate_w: t("ffn_gate.weight", &[f, h])?,
                up_w: t("ffn_up.weight", &[f, h])?,
                down_w: t("ffn_down.weight", &[h, f])?,
            });
        }
        let img_break = get("v.token_embd.img_break", &[text_hidden])?.to_vec1::<f32>().map_err(ce)?;
        Ok(Self {
            patch_w: get("v.patch_embd.weight", &[h, 3, p, p])?.reshape((h, 3 * p * p)).map_err(ce)?,
            pre_ln: get("v.pre_ln.weight", &[h])?,
            blocks,
            mm1_w: get("mm.1.weight", &[text_hidden, h])?,
            mm1_b: get("mm.1.bias", &[text_hidden])?,
            mm2_w: get("mm.2.weight", &[text_hidden, text_hidden])?,
            mm2_b: get("mm.2.bias", &[text_hidden])?,
            img_break,
            spec: spec.clone(),
            device,
        })
    }

    /// Patch grid `(rows, cols)` a `width x height` picture becomes: at most `image_size` on the longest edge, and,
    /// when the span would exceed [`MAX_SPAN`], the longest edge lowered one patch at a time until it fits.
    pub fn grid_for(&self, width: usize, height: usize) -> Result<(usize, usize)> {
        let p = self.spec.patch_size;
        let mut edge = self.spec.image_size;
        loop {
            let (r, c) = pixtral_grid(width, height, edge, p)?;
            if r * c + r - 1 <= MAX_SPAN {
                return Ok((r, c));
            }
            // SECURITY: strictly decreasing, stops at one patch (CWE-400, CWE-835).
            edge = edge.checked_sub(p).filter(|&e| e >= p).ok_or_else(|| {
                RuntimeError::InvalidInput("picture size is outside the encoder budget".into())
            })?;
        }
    }

    /// Span positions a picture takes: `rows * cols` patch tokens plus one `[IMG_BREAK]` after every row but the
    /// last.
    pub fn span_len(&self, width: usize, height: usize) -> Result<usize> {
        let (r, c) = self.grid_for(width, height)?;
        Ok(r * c + r - 1)
    }

    /// Encodes one picture into span vectors of the text width, row-major with the `[IMG_BREAK]` embedding after
    /// each row but the last, and returns the patch grid `(rows, cols)`.
    ///
    /// # Security
    /// Pixel budget enforced by [`Self::grid_for`]; shapes were checked at load (CWE-20, CWE-400).
    pub fn encode(&self, img: &Rgb) -> Result<(Vec<Vec<f32>>, (usize, usize))> {
        let sp = &self.spec;
        let (p, h) = (sp.patch_size, sp.hidden);
        let (rows, cols) = self.grid_for(img.width as usize, img.height as usize)?;
        let (ph, pw) = (rows * p, cols * p);
        let resized = resize_triangle(img, pw, ph)?;
        // Patches row-major, each flattened as (c, ky, kx) like the conv weight; `/ 255` then mean / std.
        let n = rows * cols;
        let mut patches = vec![0.0f32; n * 3 * p * p];
        for py in 0..rows {
            for px in 0..cols {
                let row = &mut patches[(py * cols + px) * 3 * p * p..][..3 * p * p];
                for c in 0..3 {
                    for ky in 0..p {
                        for kx in 0..p {
                            let v = resized[((py * p + ky) * pw + px * p + kx) * 3 + c] / 255.0;
                            row[(c * p + ky) * p + kx] = (v - sp.image_mean[c]) / sp.image_std[c];
                        }
                    }
                }
            }
        }
        let dev = &self.device;
        let eps = sp.eps;
        let mut x = Tensor::from_vec(patches, (n, 3 * p * p), dev)
            .and_then(|t| t.matmul(&self.patch_w.t()?))
            .and_then(|t| candle_nn::ops::rms_norm(&t, &self.pre_ln, eps))
            .map_err(ce)?;
        // Axial 2-D RoPE (Hugging Face `PixtralVisionRotaryEmbedding`): with inv[j] = theta^(-2j / hd), rotary pair
        // k < hd / 4 turns by row * inv[2k], pair k >= hd / 4 by col * inv[2(k - hd / 4) + 1]. The GGUF stores q / k
        // in the adjacent-pair layout (pair k = dims 2k, 2k + 1; Mistral's native order, which llama.cpp's
        // `build_rope_2d` also uses), not Hugging Face's split-half order, so pairs are adjacent here.
        let heads = sp.heads;
        let hd = h / heads;
        let half = hd / 2;
        let quarter = half / 2;
        let inv = |j: usize| 1.0 / ROPE_THETA.powf((2 * j) as f64 / hd as f64);
        let mut cos = vec![0.0f32; n * half];
        let mut sin = vec![0.0f32; n * half];
        for t in 0..n {
            let (py, px) = (t / cols, t % cols);
            for k in 0..half {
                let ang = if k < quarter { py as f64 * inv(2 * k) } else { px as f64 * inv(2 * (k - quarter) + 1) };
                cos[t * half + k] = ang.cos() as f32;
                sin[t * half + k] = ang.sin() as f32;
            }
        }
        let cos = Tensor::from_vec(cos, (n, half, 1), dev).map_err(ce)?;
        let sin = Tensor::from_vec(sin, (n, half, 1), dev).map_err(ce)?;
        let rope = |x: &Tensor| -> Result<Tensor> {
            let x = x.reshape((n, half, 2)).map_err(ce)?;
            let a = x.narrow(2, 0, 1).map_err(ce)?;
            let b = x.narrow(2, 1, 1).map_err(ce)?;
            let ra = a.broadcast_mul(&cos).and_then(|t| t.sub(&b.broadcast_mul(&sin)?)).map_err(ce)?;
            let rb = b.broadcast_mul(&cos).and_then(|t| t.add(&a.broadcast_mul(&sin)?)).map_err(ce)?;
            Tensor::cat(&[&ra, &rb], 2).and_then(|t| t.reshape((n, hd))).map_err(ce)
        };
        let scale = 1.0 / (hd as f64).sqrt();
        for b in &self.blocks {
            let y = candle_nn::ops::rms_norm(&x, &b.attn_norm, eps).map_err(ce)?;
            let q = y.matmul(&b.q_w.t().map_err(ce)?).map_err(ce)?;
            let k = y.matmul(&b.k_w.t().map_err(ce)?).map_err(ce)?;
            let v = y.matmul(&b.v_w.t().map_err(ce)?).map_err(ce)?;
            // One head at a time keeps the score matrix at n x n floats (CWE-400). One picture: no mask.
            let mut outs = Vec::with_capacity(heads);
            for hi in 0..heads {
                let qh = rope(&q.narrow(1, hi * hd, hd).and_then(|t| t.contiguous()).map_err(ce)?)?;
                let kh = rope(&k.narrow(1, hi * hd, hd).and_then(|t| t.contiguous()).map_err(ce)?)?;
                let vh = v.narrow(1, hi * hd, hd).and_then(|t| t.contiguous()).map_err(ce)?;
                let scores = qh
                    .matmul(&kh.t().map_err(ce)?.contiguous().map_err(ce)?)
                    .and_then(|t| t.affine(scale, 0.0))
                    .map_err(ce)?;
                let probs = candle_nn::ops::softmax_last_dim(&scores).map_err(ce)?;
                outs.push(probs.matmul(&vh).map_err(ce)?);
            }
            let attn = Tensor::cat(&outs, 1).map_err(ce)?;
            x = x.add(&attn.matmul(&b.o_w.t().map_err(ce)?).map_err(ce)?).map_err(ce)?;
            // SwiGLU MLP without biases: down(silu(gate y) * up y).
            let y = candle_nn::ops::rms_norm(&x, &b.ffn_norm, eps).map_err(ce)?;
            let g = y.matmul(&b.gate_w.t().map_err(ce)?).map_err(ce)?;
            let u = y.matmul(&b.up_w.t().map_err(ce)?).map_err(ce)?;
            let d = candle_nn::ops::silu(&g)
                .and_then(|g| g.mul(&u))
                .and_then(|t| t.matmul(&b.down_w.t()?))
                .map_err(ce)?;
            x = x.add(&d).map_err(ce)?;
        }
        // Projector (Hugging Face `LlavaMultiModalProjector`, `gelu`): Linear, exact GELU, Linear.
        let x = x
            .matmul(&self.mm1_w.t().map_err(ce)?)
            .and_then(|t| t.broadcast_add(&self.mm1_b))
            .and_then(|t| t.gelu_erf())
            .and_then(|t| t.matmul(&self.mm2_w.t()?))
            .and_then(|t| t.broadcast_add(&self.mm2_b))
            .map_err(ce)?;
        let toks: Vec<Vec<f32>> = x.to_vec2().map_err(ce)?;
        let mut out = Vec::with_capacity(n + rows - 1);
        for (r, row) in toks.chunks(cols).enumerate() {
            out.extend(row.iter().cloned());
            if r + 1 < rows {
                out.push(self.img_break.clone());
            }
        }
        // SECURITY: refuse non-finite output instead of feeding NaN/inf into the text model (CWE-754).
        if out.iter().flatten().any(|v| !v.is_finite()) {
            return Err(RuntimeError::Format("vision encoder produced non-finite values".into()));
        }
        Ok((out, (rows, cols)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The grid follows Hugging Face's rule: floor scaling past the longest edge, then whole patches rounded up.
    #[test]
    fn pixtral_grid_matches_reference_rule() {
        assert_eq!(pixtral_grid(384, 256, 1024, 16).unwrap(), (16, 24));
        // 1000 x 700: no scaling; ceil(700 / 16) = 44, ceil(1000 / 16) = 63.
        assert_eq!(pixtral_grid(1000, 700, 1024, 16).unwrap(), (44, 63));
        // 2400 x 400: ratio 2.34375 -> 1024 x 170 -> 11 x 64.
        assert_eq!(pixtral_grid(2400, 400, 1024, 16).unwrap(), (11, 64));
        assert_eq!(pixtral_grid(17, 1, 1024, 16).unwrap(), (1, 2));
        assert!(pixtral_grid(0, 10, 1024, 16).is_err());
        assert!(pixtral_grid(1, 4096, 1024, 16).is_err());
    }
}
