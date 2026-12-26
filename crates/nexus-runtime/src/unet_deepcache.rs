// =============================================================================
// Security references in this file: CWE-20, CWE-400, CWE-200 (cited in the comments below).
//
// File: crates/nexus-runtime/src/unet_deepcache.rs
// Purpose: Neuro-Synaptic plan task NNS-7 part 2 (docs/roadmap/NEURO-SYNAPTIC-PLAN.md): the SD 2 U-Net with
//          DeepCache-style inner feature caching (Ma, Fang and Wang, "DeepCache", CVPR 2024). Neighbouring denoising
//          steps change the deep, low-resolution features of the U-Net very little, while the shallow,
//          full-resolution blocks carry the detail. A full step runs the whole U-Net and keeps every up-block
//          output; a "shallow" step runs only the outer `depth` down blocks and the outer `depth` up blocks and takes
//          the deeper part from the last full step. Unlike the whole-step cache (`neuro_step_cache.rs`, part 1), a
//          shallow step still sees this step's latent, timestep and text, so fine detail keeps changing.
//          The model code is the U-Net of candle-transformers 0.11.1 (`stable_diffusion::unet_2d`, MIT OR
//          Apache-2.0), reproduced here because that type keeps its blocks private; `forward` is the same
//          computation in the same order (a test checks it bit for bit against candle's type), and the blocks
//          themselves are candle's public block types with the same weight names.
// Inputs/Outputs: weights from a `VarBuilder` over a verified, size-capped safetensors file (loaded by
//                 `image_diffusion_sd.rs`); latents, timesteps and text embeddings from the pipeline (in-process).
// Trust Boundaries: none crossed here; the pipeline validates every request before a tensor is built.
// Security Controls:
//   - CWE-20: a shallow step is refused unless a full step of this run stored features of the same batch and
//     size, and `depth` is checked against the block count; a refused step returns an error, never a guess.
//   - CWE-400: one set of up-block features per run (a few tens of MiB at 512 x 512), dropped with the run.
//   - CWE-200: the cache holds numbers of the current picture only, never prompts or pixels, and never outlives
//     the call that made it.
//   - NNS-SR-1: shallow steps happen only when the operator turns the deep cache on; `forward` alone is the
//     unchanged model.
//   - PRC-20 (2026-12-12): optional SDXL `text_time` add-embedding (diffusers `addition_embed_type = "text_time"`:
//     sinusoidal projection of the six size/crop ids + pooled text embedding -> MLP -> added to the time embedding),
//     which candle-transformers 0.11.1 lacks. Built only by [`DeepCacheUNet::with_text_time`]; an SD 2 U-Net has no
//     add-embedding and its `forward` path is unchanged (the bit-identity test below still guards it). A model with
//     the add-embedding refuses a pass without the extra conditioning, and checks its shape (CWE-20, fail closed).
// Dependencies: candle-core / candle-nn / candle-transformers 0.11.1 (already workspace dependencies); no new
//               crate.
// =============================================================================

use candle_core::{Result, Tensor};
use candle_nn as nn;
use candle_nn::Module;
use candle_transformers::models::stable_diffusion::embeddings::{TimestepEmbedding, Timesteps};
use candle_transformers::models::stable_diffusion::unet_2d::{
    BlockConfig, UNet2DConditionModelConfig,
};
// The blocks come from the vendored copy (crate::sd_blocks) so the feed-forward GELU can be the exact one (QA-05).
use crate::sd_blocks::unet_2d_blocks::{
    CrossAttnDownBlock2D, CrossAttnDownBlock2DConfig, CrossAttnUpBlock2D, CrossAttnUpBlock2DConfig,
    DownBlock2D, DownBlock2DConfig, UNetMidBlock2DCrossAttn, UNetMidBlock2DCrossAttnConfig,
    UpBlock2D, UpBlock2DConfig,
};
// PRC-20 speed: FastConv2d = candle's conv unless the U-Net is built inside sd_blocks::fast::build_fast.
use crate::sd_blocks::fast::{conv2d, FastConv2d as Conv2d};

/// Deepest `depth` a shallow step may use (outer blocks recomputed). Deeper gives closer pictures, less saving.
pub const MAX_DEPTH: usize = 2;

enum DownBlock {
    Basic(DownBlock2D),
    CrossAttn(CrossAttnDownBlock2D),
}

enum UpBlock {
    Basic(UpBlock2D),
    CrossAttn(CrossAttnUpBlock2D),
}

/// What a step's U-Net pass does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UNetPass {
    /// The whole U-Net; stores the up-block features for later shallow steps.
    Full,
    /// Only the outer `depth` down and up blocks (1..=`MAX_DEPTH`); the rest comes from the last full step.
    Shallow(usize),
}

/// Up-block outputs of the last full pass of one run.
#[derive(Default)]
pub struct DeepFeatures {
    /// `ups[i]` is the output of up block `i` (index 0 = deepest).
    ups: Vec<Tensor>,
}

/// PRC-20: SDXL's `text_time` add-embedding (diffusers `add_time_proj` + `add_embedding`).
struct TextTimeEmbedding {
    /// Sinusoidal projection of each of the six time ids (`addition_time_embed_dim`, 256 for SDXL).
    time_proj: Timesteps,
    /// Width of one projected id.
    time_dim: usize,
    /// Width of the pooled text embedding (1280 for SDXL's second CLIP).
    text_dim: usize,
    /// `linear_1` (text_dim + 6 * time_dim -> time_embed_dim), SiLU, `linear_2`: the same block type as the time MLP.
    embedding: TimestepEmbedding,
}

/// PRC-20: the extra conditioning of an SDXL U-Net pass.
pub struct AddedCond<'a> {
    /// Pooled, projected text embedding of the second text encoder, `(batch, text_dim)`.
    pub text_embeds: &'a Tensor,
    /// `(batch, 6)`: original height, original width, crop top, crop left, target height, target width.
    pub time_ids: &'a Tensor,
}

/// SD 2 U-Net with DeepCache support. Weight names and layout are those of diffusers / candle.
pub struct DeepCacheUNet {
    conv_in: Conv2d,
    time_proj: Timesteps,
    time_embedding: TimestepEmbedding,
    /// PRC-20: present only for SDXL-type U-Nets (`addition_embed_type = "text_time"`).
    add_embedding: Option<TextTimeEmbedding>,
    down_blocks: Vec<DownBlock>,
    mid_block: UNetMidBlock2DCrossAttn,
    up_blocks: Vec<UpBlock>,
    conv_norm_out: crate::sd_blocks::par::GroupNorm,
    conv_out: Conv2d,
    config: UNet2DConditionModelConfig,
}

impl DeepCacheUNet {
    /// Builds the U-Net from `vs` (same construction as candle's `UNet2DConditionModel::new`, without flash
    /// attention).
    ///
    /// # Errors
    /// Missing or mis-shaped weights.
    pub fn new(
        vs: nn::VarBuilder,
        in_channels: usize,
        out_channels: usize,
        config: UNet2DConditionModelConfig,
    ) -> Result<Self> {
        Self::new_with_gelu(vs, in_channels, out_channels, config, false)
    }

    /// Like [`Self::new`], choosing the attention feed-forward GELU: `exact_gelu = true` is the erf GELU that
    /// diffusers runs (matches the reference picture, QA-05); `false` is candle's tanh approximation (bit-identical
    /// to `candle_transformers`' U-Net).
    ///
    /// # Errors
    /// Missing or mis-shaped weights.
    pub fn new_with_gelu(
        vs: nn::VarBuilder,
        in_channels: usize,
        out_channels: usize,
        config: UNet2DConditionModelConfig,
        exact_gelu: bool,
    ) -> Result<Self> {
        let use_flash_attn = false;
        let n_blocks = config.blocks.len();
        if n_blocks == 0 {
            candle_core::bail!("deep-cache unet: no blocks");
        }
        let b_channels = config.blocks[0].out_channels;
        let bl_channels = config.blocks[n_blocks - 1].out_channels;
        let bl_attention_head_dim = config.blocks[n_blocks - 1].attention_head_dim;
        let time_embed_dim = b_channels * 4;
        let conv_cfg = nn::Conv2dConfig {
            padding: 1,
            ..Default::default()
        };
        let conv_in = conv2d(in_channels, b_channels, 3, conv_cfg, vs.pp("conv_in"))?;
        let time_proj = Timesteps::new(b_channels, config.flip_sin_to_cos, config.freq_shift);
        let time_embedding =
            TimestepEmbedding::new(vs.pp("time_embedding"), b_channels, time_embed_dim)?;

        let vs_db = vs.pp("down_blocks");
        let down_blocks = (0..n_blocks)
            .map(|i| {
                let BlockConfig {
                    out_channels,
                    use_cross_attn,
                    attention_head_dim,
                } = config.blocks[i];
                let sliced_attention_size = match config.sliced_attention_size {
                    Some(0) => Some(attention_head_dim / 2),
                    _ => config.sliced_attention_size,
                };
                let in_channels = if i > 0 {
                    config.blocks[i - 1].out_channels
                } else {
                    b_channels
                };
                let db_cfg = DownBlock2DConfig {
                    num_layers: config.layers_per_block,
                    resnet_eps: config.norm_eps,
                    resnet_groups: config.norm_num_groups,
                    add_downsample: i < n_blocks - 1,
                    downsample_padding: config.downsample_padding,
                    ..Default::default()
                };
                if let Some(transformer_layers_per_block) = use_cross_attn {
                    let cfg = CrossAttnDownBlock2DConfig {
                        downblock: db_cfg,
                        attn_num_head_channels: attention_head_dim,
                        cross_attention_dim: config.cross_attention_dim,
                        sliced_attention_size,
                        use_linear_projection: config.use_linear_projection,
                        transformer_layers_per_block,
                        exact_gelu,
                    };
                    Ok(DownBlock::CrossAttn(CrossAttnDownBlock2D::new(
                        vs_db.pp(i.to_string()),
                        in_channels,
                        out_channels,
                        Some(time_embed_dim),
                        use_flash_attn,
                        cfg,
                    )?))
                } else {
                    Ok(DownBlock::Basic(DownBlock2D::new(
                        vs_db.pp(i.to_string()),
                        in_channels,
                        out_channels,
                        Some(time_embed_dim),
                        db_cfg,
                    )?))
                }
            })
            .collect::<Result<Vec<_>>>()?;

        let mid_transformer_layers_per_block =
            config.blocks[n_blocks - 1].use_cross_attn.unwrap_or(1);
        let mid_cfg = UNetMidBlock2DCrossAttnConfig {
            resnet_eps: config.norm_eps,
            output_scale_factor: config.mid_block_scale_factor,
            cross_attn_dim: config.cross_attention_dim,
            attn_num_head_channels: bl_attention_head_dim,
            resnet_groups: Some(config.norm_num_groups),
            use_linear_projection: config.use_linear_projection,
            transformer_layers_per_block: mid_transformer_layers_per_block,
            exact_gelu,
            ..Default::default()
        };
        let mid_block = UNetMidBlock2DCrossAttn::new(
            vs.pp("mid_block"),
            bl_channels,
            Some(time_embed_dim),
            use_flash_attn,
            mid_cfg,
        )?;

        let vs_ub = vs.pp("up_blocks");
        let up_blocks = (0..n_blocks)
            .map(|i| {
                let BlockConfig {
                    out_channels,
                    use_cross_attn,
                    attention_head_dim,
                } = config.blocks[n_blocks - 1 - i];
                let sliced_attention_size = match config.sliced_attention_size {
                    Some(0) => Some(attention_head_dim / 2),
                    _ => config.sliced_attention_size,
                };
                let prev_out_channels = if i > 0 {
                    config.blocks[n_blocks - i].out_channels
                } else {
                    bl_channels
                };
                let in_channels = {
                    let index = if i == n_blocks - 1 {
                        0
                    } else {
                        n_blocks - i - 2
                    };
                    config.blocks[index].out_channels
                };
                let ub_cfg = UpBlock2DConfig {
                    num_layers: config.layers_per_block + 1,
                    resnet_eps: config.norm_eps,
                    resnet_groups: config.norm_num_groups,
                    add_upsample: i < n_blocks - 1,
                    ..Default::default()
                };
                if let Some(transformer_layers_per_block) = use_cross_attn {
                    let cfg = CrossAttnUpBlock2DConfig {
                        upblock: ub_cfg,
                        attn_num_head_channels: attention_head_dim,
                        cross_attention_dim: config.cross_attention_dim,
                        sliced_attention_size,
                        use_linear_projection: config.use_linear_projection,
                        transformer_layers_per_block,
                        exact_gelu,
                    };
                    Ok(UpBlock::CrossAttn(CrossAttnUpBlock2D::new(
                        vs_ub.pp(i.to_string()),
                        in_channels,
                        prev_out_channels,
                        out_channels,
                        Some(time_embed_dim),
                        use_flash_attn,
                        cfg,
                    )?))
                } else {
                    Ok(UpBlock::Basic(UpBlock2D::new(
                        vs_ub.pp(i.to_string()),
                        in_channels,
                        prev_out_channels,
                        out_channels,
                        Some(time_embed_dim),
                        ub_cfg,
                    )?))
                }
            })
            .collect::<Result<Vec<_>>>()?;

        let conv_norm_out = crate::sd_blocks::par::group_norm(
            config.norm_num_groups,
            b_channels,
            config.norm_eps,
            vs.pp("conv_norm_out"),
        )?;
        let conv_out = conv2d(b_channels, out_channels, 3, conv_cfg, vs.pp("conv_out"))?;
        Ok(Self {
            conv_in,
            time_proj,
            time_embedding,
            add_embedding: None,
            down_blocks,
            mid_block,
            up_blocks,
            conv_norm_out,
            conv_out,
            config,
        })
    }

    /// PRC-20: adds SDXL's `text_time` add-embedding, read from `vs` (the same U-Net root) under `add_embedding`
    /// (`linear_1`, `linear_2`). `time_dim` is `addition_time_embed_dim` (256 for SDXL), `text_dim` the pooled text
    /// width (1280). The input width of `linear_1` must be `text_dim + 6 * time_dim` (2816), checked by the loader.
    ///
    /// # Errors
    /// Missing or mis-shaped `add_embedding` weights.
    pub fn with_text_time(
        mut self,
        vs: nn::VarBuilder,
        time_dim: usize,
        text_dim: usize,
    ) -> Result<Self> {
        // SECURITY: widths are small fixed numbers from the caller's allow-listed config; refuse nonsense (CWE-20).
        if time_dim == 0 || time_dim > 4096 || text_dim == 0 || text_dim > 8192 {
            candle_core::bail!("sdxl unet: add-embedding widths out of range");
        }
        let time_embed_dim = self.config.blocks[0].out_channels * 4;
        // diffusers: `add_time_proj = Timesteps(addition_time_embed_dim, flip_sin_to_cos, freq_shift)`.
        let time_proj = Timesteps::new(
            time_dim,
            self.config.flip_sin_to_cos,
            self.config.freq_shift,
        );
        let embedding = TimestepEmbedding::new(
            vs.pp("add_embedding"),
            text_dim + 6 * time_dim,
            time_embed_dim,
        )?;
        self.add_embedding = Some(TextTimeEmbedding {
            time_proj,
            time_dim,
            text_dim,
            embedding,
        });
        Ok(self)
    }

    /// True when the U-Net has the SDXL add-embedding (and so needs [`AddedCond`] on every pass).
    pub fn needs_added_cond(&self) -> bool {
        self.add_embedding.is_some()
    }

    /// The SDXL add-embedding for `added`, `(batch, time_embed_dim)`.
    fn added_embedding(
        &self,
        ae: &TextTimeEmbedding,
        added: &AddedCond<'_>,
        bsize: usize,
    ) -> Result<Tensor> {
        // SECURITY: shapes are checked before any arithmetic; a wrong batch or width is refused (CWE-20).
        let (tb, tw) = added.text_embeds.dims2()?;
        let (ib, iw) = added.time_ids.dims2()?;
        if tb != bsize || ib != bsize || tw != ae.text_dim || iw != 6 {
            candle_core::bail!("sdxl unet: added conditioning has the wrong shape");
        }
        // diffusers: time_embeds = add_time_proj(time_ids.flatten()).reshape(batch, -1)
        let ids = added.time_ids.flatten_all()?;
        let time_embeds = ae
            .time_proj
            .forward(&ids)?
            .reshape((bsize, 6 * ae.time_dim))?;
        let time_embeds = time_embeds.to_dtype(added.text_embeds.dtype())?;
        // add_embeds = concat([text_embeds, time_embeds], dim=-1); aug_emb = add_embedding(add_embeds)
        let add_embeds = Tensor::cat(&[added.text_embeds, &time_embeds], 1)?;
        ae.embedding.forward(&add_embeds)
    }

    /// The plain U-Net (identical to candle's `UNet2DConditionModel::forward`).
    ///
    /// # Errors
    /// Shape errors from candle.
    pub fn forward(&self, xs: &Tensor, timestep: f64, text: &Tensor) -> Result<Tensor> {
        self.forward_pass(xs, timestep, text, UNetPass::Full, None)
    }

    /// One pass with DeepCache: `Full` runs everything and stores the up-block outputs in `feats`; `Shallow(d)`
    /// runs the outer `d` down and up blocks and reuses `feats` for the rest.
    ///
    /// # Errors
    /// A shallow pass without stored features of the same shape, `d` out of range (CWE-20), or candle errors.
    pub fn forward_pass(
        &self,
        xs: &Tensor,
        timestep: f64,
        text: &Tensor,
        pass: UNetPass,
        feats: Option<&mut DeepFeatures>,
    ) -> Result<Tensor> {
        self.forward_pass_added(xs, timestep, text, None, pass, feats)
    }

    /// [`Self::forward_pass`] with the SDXL extra conditioning (PRC-20). `added` must be `Some` exactly when the
    /// U-Net has the add-embedding ([`Self::needs_added_cond`]).
    ///
    /// # Errors
    /// As `forward_pass`, plus a missing, unexpected or mis-shaped `added` (CWE-20, fail closed).
    pub fn forward_pass_added(
        &self,
        xs: &Tensor,
        timestep: f64,
        text: &Tensor,
        added: Option<&AddedCond<'_>>,
        pass: UNetPass,
        feats: Option<&mut DeepFeatures>,
    ) -> Result<Tensor> {
        let (bsize, _channels, height, width) = xs.dims4()?;
        let device = xs.device();
        let n_blocks = self.config.blocks.len();
        let num_upsamplers = n_blocks - 1;
        let default_overall_up_factor = 2usize.pow(num_upsamplers as u32);
        let forward_upsample_size =
            height % default_overall_up_factor != 0 || width % default_overall_up_factor != 0;
        // How many outer blocks run; `n_blocks` (all) on a full pass.
        let depth = match pass {
            UNetPass::Full => n_blocks,
            // SECURITY: depth must leave at least one cached block and stay within the cap (CWE-20).
            UNetPass::Shallow(d) if (1..=MAX_DEPTH).contains(&d) && d < n_blocks => d,
            UNetPass::Shallow(_) => candle_core::bail!("deep-cache unet: depth out of range"),
        };
        let xs = if self.config.center_input_sample {
            ((xs * 2.0)? - 1.0)?
        } else {
            xs.clone()
        };
        let emb = (Tensor::ones(bsize, xs.dtype(), device)? * timestep)?;
        let emb = self.time_proj.forward(&emb)?;
        let emb = self.time_embedding.forward(&emb)?;
        // PRC-20: SDXL adds the text_time embedding to the time embedding (diffusers `emb = emb + aug_emb`).
        let emb = match (&self.add_embedding, added) {
            (None, None) => emb,
            (Some(ae), Some(a)) => (emb + self.added_embedding(ae, a, bsize)?)?,
            // SECURITY: fail closed - never run an SDXL U-Net without its conditioning, or ignore extra input.
            (Some(_), None) => candle_core::bail!("sdxl unet: added conditioning missing"),
            (None, Some(_)) => candle_core::bail!("unet: no add-embedding for added conditioning"),
        };
        let xs = self.conv_in.forward(&xs)?;
        let mut down_block_res_xs = vec![xs.clone()];
        let mut xs = xs;
        for down_block in self.down_blocks.iter().take(depth) {
            let (out, res_xs) = match down_block {
                DownBlock::Basic(b) => b.forward(&xs, Some(&emb))?,
                DownBlock::CrossAttn(b) => b.forward(&xs, Some(&emb), Some(text))?,
            };
            down_block_res_xs.extend(res_xs);
            xs = out;
        }
        let first_up = n_blocks - depth;
        let mut xs = if depth == n_blocks {
            self.mid_block.forward(&xs, Some(&emb), Some(text))?
        } else {
            // The downsample output of the last recomputed down block feeds a cached (deeper) up block only.
            down_block_res_xs.pop();
            let cached = feats
                .as_deref()
                .and_then(|f| f.ups.get(first_up - 1))
                .ok_or_else(|| {
                    candle_core::Error::Msg(
                        "deep-cache unet: shallow pass without a full pass".into(),
                    )
                })?;
            // SECURITY: the stored features must come from a pass of the same batch and size (CWE-20).
            let want_hw = down_block_res_xs
                .last()
                .map(|t| t.dims4())
                .transpose()?
                .map(|d| (d.2, d.3));
            let (cb, _, ch, cw) = cached.dims4()?;
            if cb != bsize || want_hw != Some((ch, cw)) {
                candle_core::bail!("deep-cache unet: stored features do not match this pass");
            }
            cached.clone()
        };
        let store = depth == n_blocks;
        let mut ups = Vec::new();
        let mut upsample_size = None;
        for (i, up_block) in self.up_blocks.iter().enumerate().skip(first_up) {
            let n_resnets = match up_block {
                UpBlock::Basic(b) => b.resnets.len(),
                UpBlock::CrossAttn(b) => b.upblock.resnets.len(),
            };
            if down_block_res_xs.len() < n_resnets {
                candle_core::bail!("deep-cache unet: residual bookkeeping");
            }
            let res_xs = down_block_res_xs.split_off(down_block_res_xs.len() - n_resnets);
            if i < n_blocks - 1 && forward_upsample_size {
                let (_, _, h, w) = down_block_res_xs
                    .last()
                    .ok_or_else(|| {
                        candle_core::Error::Msg("deep-cache unet: residual bookkeeping".into())
                    })?
                    .dims4()?;
                upsample_size = Some((h, w))
            }
            xs = match up_block {
                UpBlock::Basic(b) => b.forward(&xs, &res_xs, Some(&emb), upsample_size)?,
                UpBlock::CrossAttn(b) => {
                    b.forward(&xs, &res_xs, Some(&emb), upsample_size, Some(text))?
                }
            };
            if store {
                ups.push(xs.clone());
            }
        }
        if store {
            if let Some(f) = feats {
                f.ups = ups;
            }
        }
        // LTX-E32: norm and SiLU in one pass (par.rs; the same bits).
        self.conv_out
            .forward(&self.conv_norm_out.forward_silu(&xs, None)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use candle_core::{DType, Device};
    use candle_transformers::models::stable_diffusion::unet_2d::UNet2DConditionModel;

    fn tiny_config() -> UNet2DConditionModelConfig {
        let bc = |out_channels, use_cross_attn, attention_head_dim| BlockConfig {
            out_channels,
            use_cross_attn,
            attention_head_dim,
        };
        UNet2DConditionModelConfig {
            blocks: vec![bc(32, Some(1), 2), bc(64, Some(1), 2), bc(64, None, 2)],
            cross_attention_dim: 16,
            layers_per_block: 1,
            norm_num_groups: 8,
            use_linear_projection: true,
            ..Default::default()
        }
    }

    fn models() -> (UNet2DConditionModel, DeepCacheUNet) {
        let dev = Device::Cpu;
        let vm = nn::VarMap::new();
        let vb = nn::VarBuilder::from_varmap(&vm, DType::F32, &dev);
        // candle's type first: it creates every weight (random init) under the shared names; ours reads the same.
        let a = UNet2DConditionModel::new(vb.clone(), 4, 4, false, tiny_config()).unwrap();
        let b = DeepCacheUNet::new(vb, 4, 4, tiny_config()).unwrap();
        (a, b)
    }

    fn inputs() -> (Tensor, Tensor) {
        let dev = Device::Cpu;
        let x = Tensor::randn(0f32, 1.0, (2, 4, 16, 16), &dev).unwrap();
        let t = Tensor::randn(0f32, 1.0, (2, 5, 16), &dev).unwrap();
        (x, t)
    }

    #[test]
    fn forward_is_bit_identical_to_candle() {
        let (a, b) = models();
        let (x, t) = inputs();
        let ya = a
            .forward(&x, 500.0, &t)
            .unwrap()
            .flatten_all()
            .unwrap()
            .to_vec1::<f32>()
            .unwrap();
        let yb = b
            .forward(&x, 500.0, &t)
            .unwrap()
            .flatten_all()
            .unwrap()
            .to_vec1::<f32>()
            .unwrap();
        assert_eq!(ya, yb);
    }

    #[test]
    fn exact_gelu_changes_the_output_slightly() {
        let dev = Device::Cpu;
        let vm = nn::VarMap::new();
        let vb = nn::VarBuilder::from_varmap(&vm, DType::F32, &dev);
        let a = DeepCacheUNet::new(vb.clone(), 4, 4, tiny_config()).unwrap();
        let b = DeepCacheUNet::new_with_gelu(vb, 4, 4, tiny_config(), true).unwrap();
        let (x, t) = inputs();
        let ya = a
            .forward(&x, 500.0, &t)
            .unwrap()
            .flatten_all()
            .unwrap()
            .to_vec1::<f32>()
            .unwrap();
        let yb = b
            .forward(&x, 500.0, &t)
            .unwrap()
            .flatten_all()
            .unwrap()
            .to_vec1::<f32>()
            .unwrap();
        assert_ne!(ya, yb, "the exact GELU must be in use");
        let max = ya
            .iter()
            .zip(&yb)
            .map(|(p, q)| (p - q).abs())
            .fold(0f32, f32::max);
        assert!(max < 0.05, "same weights, nearly the same function: {max}");
    }

    #[test]
    fn shallow_pass_on_the_same_input_equals_the_full_pass() {
        let (_, b) = models();
        let (x, t) = inputs();
        let mut f = DeepFeatures::default();
        // No stored features yet: refused.
        assert!(b
            .forward_pass(&x, 500.0, &t, UNetPass::Shallow(1), Some(&mut f))
            .is_err());
        let full = b
            .forward_pass(&x, 500.0, &t, UNetPass::Full, Some(&mut f))
            .unwrap();
        let full = full.flatten_all().unwrap().to_vec1::<f32>().unwrap();
        for d in 1..=2 {
            let s = b
                .forward_pass(&x, 500.0, &t, UNetPass::Shallow(d), Some(&mut f))
                .unwrap();
            assert_eq!(
                s.flatten_all().unwrap().to_vec1::<f32>().unwrap(),
                full,
                "depth {d}"
            );
        }
        // A new step (other timestep) changes the shallow output, so detail still tracks the step.
        let s = b
            .forward_pass(&x, 300.0, &t, UNetPass::Shallow(1), Some(&mut f))
            .unwrap();
        assert_ne!(s.flatten_all().unwrap().to_vec1::<f32>().unwrap(), full);
        // Bad depth and mismatched batch are refused (CWE-20).
        assert!(b
            .forward_pass(&x, 500.0, &t, UNetPass::Shallow(3), Some(&mut f))
            .is_err());
        assert!(b
            .forward_pass(&x, 500.0, &t, UNetPass::Shallow(0), Some(&mut f))
            .is_err());
        let x1 = x.narrow(0, 0, 1).unwrap();
        let t1 = t.narrow(0, 0, 1).unwrap();
        assert!(b
            .forward_pass(&x1, 500.0, &t1, UNetPass::Shallow(1), Some(&mut f))
            .is_err());
    }
}
