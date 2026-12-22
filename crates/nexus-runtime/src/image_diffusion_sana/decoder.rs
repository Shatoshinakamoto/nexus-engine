// =============================================================================
// Security references in this file: CWE-20, CWE-400, CWE-754 (cited in the comments below).
//
// File: crates/nexus-runtime/src/image_diffusion_sana/decoder.rs
// @security CWE-20 (config and shapes checked), CWE-400 (fixed layer counts), CWE-754 (fail closed)
// Purpose: LTX-E31 step 1: the decoder of Sana's autoencoder (DC-AE, 32 times smaller latents with 32 channels),
//          native. It turns `[1, 32, h, w]` latents into a `[1, 3, 32 h, 32 w]` picture.
// How:     six stages. Each but the first doubles the picture: a 3x3 convolution of the enlarged picture, plus a
//          shortcut that spreads the channels over the new pixels. The first three stages hold blocks with linear
//          attention and a gated depthwise feed-forward, the last three plain residual blocks. Every layer keeps the
//          channels first, and the norm, the activation and the residual run on each band of pixels right after the
//          convolution that made it (`Conv::forward_then`), so no layer needs a picture-sized buffer of its own.
//          The enlarged picture is never built (`doubled` input).
// Inputs:  the decoder's tensors, latents.
// Outputs: the picture, about -1..1.
// Trust boundary: weights come from disk (untrusted data); every name and shape is checked.
// Security controls: CWE-20 / CWE-754 through `Weights`; CWE-400: widths and depths are constants of this
//   architecture, never read from the file.
// Credits: architecture after "Deep Compression Autoencoder" (MIT Han Lab, NVIDIA) and its implementation in
//   Hugging Face diffusers (Apache-2.0), read for the exact layer order; no code was copied.
// Dependencies: candle-core, rayon (already in the workspace).
// =============================================================================

use candle_core::{bail, Result, Tensor};
use rayon::prelude::*;

use super::weights::Weights;
use crate::sd_blocks::conv::{split_rows, Conv};
use crate::sd_blocks::fast::with_f32;
use crate::sd_blocks::planes::{
    linear_attention, silu_finish, GatedDepthwise, RmsNorm, Separable,
};

/// Channels of a latent pixel.
pub const LATENT: usize = 32;
/// How many picture pixels one latent pixel covers, per side.
pub const SCALE: usize = 32;
/// Channels of the stages, from the picture side to the latent side.
const WIDTHS: [usize; 6] = [128, 256, 512, 512, 1024, 1024];
/// Stages below this one are plain residual blocks, the others attention blocks.
const FIRST_ATTENTION: usize = 3;
/// Blocks per stage.
const BLOCKS: usize = 3;
/// Channels of one attention head.
const HEAD: usize = 32;

/// `conv`, then `norm` plus `residual` on every band as it is finished.
fn conv_norm_add(conv: &Conv, norm: &RmsNorm, x: &Tensor, residual: &Tensor) -> Result<Tensor> {
    let (_, _, h, w) = residual.dims4()?;
    with_f32(residual, |r| {
        conv.forward_then(
            x,
            false,
            Some(&|planes: &mut [&mut [f32]], at| norm.finish(planes, at, h * w, Some(r))),
        )
    })?
}

/// Two 3x3 convolutions with SiLU between, an RMS norm and the residual.
struct Residual {
    first: Conv,
    second: Conv,
    norm: RmsNorm,
}

impl Residual {
    fn new(ws: &mut Weights, name: &str, c: usize) -> Result<Self> {
        Ok(Self {
            first: ws.conv(&format!("{name}.conv1"), (c, c), 3, true, false)?,
            second: ws.conv(&format!("{name}.conv2"), (c, c), 3, false, false)?,
            norm: ws.rms(&format!("{name}.norm"), c, true)?,
        })
    }

    fn forward(&self, x: &Tensor) -> Result<Tensor> {
        let h = self.first.forward_then(x, false, Some(&silu_finish))?;
        conv_norm_add(&self.second, &self.norm, &h, x)
    }
}

/// Multi-scale linear attention, then a gated depthwise feed-forward; both with an RMS norm and a residual.
struct Attention {
    qkv: Conv,
    wider: Separable,
    out: Conv,
    norm: RmsNorm,
    up: Conv,
    gate: GatedDepthwise,
    down: Conv,
    norm_ff: RmsNorm,
}

impl Attention {
    fn new(ws: &mut Weights, name: &str, c: usize) -> Result<Self> {
        let (attn, ff) = (format!("{name}.attn"), format!("{name}.conv_out"));
        let scale = format!("{attn}.to_qkv_multiscale.0");
        Ok(Self {
            qkv: ws.qkv(&attn, c)?,
            wider: Separable::new(
                &ws.take(&format!("{scale}.proj_in.weight"), &[3 * c, 1, 5, 5])?,
                &ws.take(&format!("{scale}.proj_out.weight"), &[3 * c, HEAD, 1, 1])?,
            )?,
            out: ws.linear(&format!("{attn}.to_out"), (2 * c, c), false)?,
            norm: ws.rms(&format!("{attn}.norm_out"), c, true)?,
            up: ws.conv(&format!("{ff}.conv_inverted"), (c, 8 * c), 1, true, false)?,
            gate: GatedDepthwise::new(
                &ws.take(&format!("{ff}.conv_depth.weight"), &[8 * c, 1, 3, 3])?,
                &ws.take(&format!("{ff}.conv_depth.bias"), &[8 * c])?,
            )?,
            down: ws.conv(&format!("{ff}.conv_point"), (4 * c, c), 1, false, false)?,
            norm_ff: ws.rms(&format!("{ff}.norm"), c, true)?,
        })
    }

    fn forward(&self, x: &Tensor) -> Result<Tensor> {
        let heads = {
            let qkv = self.qkv.forward(x)?;
            let wider = self.wider.forward(&qkv)?;
            linear_attention(&[&qkv, &wider], HEAD)?
        };
        let x = conv_norm_add(&self.out, &self.norm, &heads, x)?;
        let h = self.up.forward_then(&x, false, Some(&silu_finish))?;
        let h = self.gate.forward(&h)?;
        conv_norm_add(&self.down, &self.norm_ff, &h, &x)
    }
}

/// Doubles the picture: a 3x3 convolution of the enlarged input plus the spread channels.
struct Upsample {
    conv: Conv,
    /// Output channels that share one input channel, over the four new pixels.
    repeats: usize,
}

impl Upsample {
    fn new(ws: &mut Weights, name: &str, (c, out): (usize, usize)) -> Result<Self> {
        Ok(Self {
            conv: ws.conv(&format!("{name}.conv"), (c, out), 3, true, false)?,
            repeats: out * 4 / c,
        })
    }

    fn forward(&self, x: &Tensor) -> Result<Tensor> {
        let (_, _, h, w) = x.dims4()?;
        let wide = 2 * w;
        with_f32(x, |v| {
            // The shortcut: new pixel (a, b) of output channel `c` takes input channel (4 c + 2 a + b) / repeats.
            let spread = |planes: &mut [&mut [f32]], at: usize| {
                for (c, plane) in planes.iter_mut().enumerate() {
                    for (i, out) in plane.chunks_mut(wide).enumerate() {
                        let y = at / wide + i;
                        let row = |b: usize| {
                            let from = ((4 * c + 2 * (y % 2) + b) / self.repeats * h + y / 2) * w;
                            &v[from..from + w]
                        };
                        let pairs = out.as_chunks_mut::<2>().0.iter_mut();
                        for (o, (&left, &right)) in pairs.zip(row(0).iter().zip(row(1))) {
                            o[0] += left;
                            o[1] += right;
                        }
                    }
                }
            };
            self.conv.forward_then(x, true, Some(&spread))
        })?
    }
}

enum Block {
    Residual(Residual),
    Attention(Box<Attention>),
}

struct Stage {
    up: Option<Upsample>,
    blocks: Vec<Block>,
}

/// The decoder.
pub struct Decoder {
    conv_in: Conv,
    stages: Vec<Stage>,
    norm: RmsNorm,
    conv_out: Conv,
}

impl Decoder {
    /// Builds the decoder from the tensors named `decoder.*`.
    ///
    /// # Errors
    /// A missing, misshapen or left-over tensor.
    pub(super) fn new(mut ws: Weights) -> Result<Self> {
        let last = WIDTHS.len() - 1;
        let conv_in = ws.conv("decoder.conv_in", (LATENT, WIDTHS[last]), 3, true, false)?;
        let mut stages = Vec::with_capacity(WIDTHS.len());
        for (i, &c) in WIDTHS.iter().enumerate().rev() {
            let name = |j: usize| format!("decoder.up_blocks.{i}.{j}");
            let up = (i < last)
                .then(|| Upsample::new(&mut ws, &name(0), (WIDTHS[i + 1], c)))
                .transpose()?;
            let first = usize::from(up.is_some());
            let blocks = (first..first + BLOCKS)
                .map(|j| {
                    Ok(if i < FIRST_ATTENTION {
                        Block::Residual(Residual::new(&mut ws, &name(j), c)?)
                    } else {
                        Block::Attention(Box::new(Attention::new(&mut ws, &name(j), c)?))
                    })
                })
                .collect::<Result<_>>()?;
            stages.push(Stage { up, blocks });
        }
        let norm = ws.rms("decoder.norm_out", WIDTHS[0], true)?;
        let conv_out = ws.conv("decoder.conv_out", (WIDTHS[0], 3), 3, true, false)?;
        ws.finish()?;
        Ok(Self {
            conv_in,
            stages,
            norm,
            conv_out,
        })
    }

    /// Decodes `[1, 32, h, w]` latents, already divided by the autoencoder's scale.
    ///
    /// # Errors
    /// Another shape, or not CPU f32.
    pub fn forward(&self, latents: &Tensor) -> Result<Tensor> {
        let (n, c, h, w) = latents.dims4()?;
        // SECURITY: one picture of the expected depth (CWE-20).
        if (n, c) != (1, LATENT) || h == 0 || w == 0 {
            bail!("latents of shape {:?}", latents.dims());
        }
        // The first layer's shortcut repeats every latent channel.
        let top = WIDTHS[WIDTHS.len() - 1];
        let repeated = latents
            .unsqueeze(2)?
            .broadcast_as((1, LATENT, top / LATENT, h, w))?
            .reshape((1, top, h, w))?;
        let mut x = (self.conv_in.forward(latents)? + repeated)?;
        for stage in &self.stages {
            if let Some(up) = &stage.up {
                x = up.forward(&x)?;
            }
            for block in &stage.blocks {
                x = match block {
                    Block::Residual(b) => b.forward(&x)?,
                    Block::Attention(b) => b.forward(&x)?,
                };
            }
        }
        self.conv_out.forward(&self.norm_and_relu(x)?)
    }

    /// The last RMS norm and a ReLU.
    fn norm_and_relu(&self, x: Tensor) -> Result<Tensor> {
        /// Pixels per task.
        const BAND: usize = 4096;
        let (_, c, h, w) = x.dims4()?;
        let mut v = x.flatten_all()?.to_vec1::<f32>()?;
        let device = x.device().clone();
        drop(x);
        split_rows(&mut v, h * w, BAND)
            .into_par_iter()
            .enumerate()
            .for_each(|(i, mut planes)| {
                self.norm.finish(&mut planes, i * BAND, h * w, None);
                for v in planes.iter_mut().flat_map(|p| p.iter_mut()) {
                    *v = v.max(0.0);
                }
            });
        Tensor::from_vec(v, (1, c, h, w), &device)
    }
}
